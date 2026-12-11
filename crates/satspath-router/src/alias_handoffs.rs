//! Prepare the exact handoffs a payer can estimate before comparing fees.

use anyhow::{ensure, Context, Result};
use bitcoin::{
    secp256k1::{Parity, PublicKey, XOnlyPublicKey},
    Network,
};
use satspath_core::{
    bip321::{parse_bip321, Bip321Instruction},
    bip353::parse_bip353_name,
    ownership::VerificationStatus,
    privacy::canonical_identifier,
    Bip353Resolution, Bip353Resolver, BitcoinNetwork, PaymentMethod, ProfileResolver,
    SignedPaymentProfile,
};
use serde::{Deserialize, Serialize};

use crate::{
    ark::{ArkAspDiscovery, ArkNetwork, LiveArkAspClient},
    ark_receive::{ark_handoff_from_bip353, build_qr_payload_with_ark_asp, decode_ark_address},
    handoff::{fmt_btc, validate_payload_at},
    lightning::{fetch_verified_method_invoice, verified_method_descriptors},
    PaymentRail, QuoteRecipient, QuoteResponse, SenderCapabilities,
};

pub struct AliasHandoffRequest<'a> {
    pub recipient: &'a str,
    pub network: &'a str,
    pub amount_sats: u64,
    pub sender: &'a SenderCapabilities,
    pub sender_ark_operator: Option<XOnlyPublicKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedHandoffs {
    pub recipient: String,
    pub network: String,
    pub amount_sats: u64,
    pub candidates: Vec<ResolvedHandoff>,
    pub rejected: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedHandoff {
    pub handoff: QuoteResponse,
    pub expires_at: Option<u64>,
}

impl AliasHandoffRequest<'_> {
    fn validate(&self) -> Result<(Network, BitcoinNetwork, ArkNetwork)> {
        satspath_core::validation::validate_amount_sats(self.amount_sats)?;
        satspath_core::privacy::validate_ascii_identifier(self.recipient)?;
        ensure!(
            !self.recipient.trim().is_empty(),
            "recipient must not be empty"
        );
        ensure!(
            self.sender.ark_server.is_some() == self.sender_ark_operator.is_some(),
            "sender Ark capability requires its ASP origin and operator key"
        );
        let ark = ArkNetwork::from_asp_name(self.network)?;
        let (bitcoin, profile) = match ark {
            ArkNetwork::Bitcoin => (Network::Bitcoin, BitcoinNetwork::Mainnet),
            ArkNetwork::Signet | ArkNetwork::Mutinynet => (Network::Signet, BitcoinNetwork::Signet),
            ArkNetwork::Regtest => (Network::Regtest, BitcoinNetwork::Regtest),
            ArkNetwork::Testnet => (Network::Testnet, BitcoinNetwork::Testnet),
        };
        Ok((bitcoin, profile, ark))
    }

    fn bundle(&self) -> ResolvedHandoffs {
        ResolvedHandoffs {
            recipient: self.recipient.to_owned(),
            amount_sats: self.amount_sats,
            network: self.network.to_owned(),
            candidates: Vec::new(),
            rejected: Vec::new(),
        }
    }
}

fn now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

fn candidate(
    request: &AliasHandoffRequest<'_>,
    recipient: &QuoteRecipient,
    method: PaymentMethod,
    payload: String,
    mut expires_at: Option<u64>,
) -> Result<ResolvedHandoff> {
    let now = now();
    ensure!(
        expires_at.is_none_or(|expiry| expiry > now),
        "alias or method evidence expired during handoff preparation"
    );
    validate_payload_at(
        &method,
        &payload,
        request.network,
        Some(request.amount_sats),
        now,
    )?;
    if matches!(method, PaymentMethod::Lightning { .. }) {
        let invoice_expiry = payload
            .parse::<lightning_invoice::Bolt11Invoice>()?
            .expires_at()
            .context("BOLT11 expiry unavailable")?
            .as_secs();
        expires_at = Some(expires_at.map_or(invoice_expiry, |expiry| expiry.min(invoice_expiry)));
    }
    Ok(ResolvedHandoff {
        handoff: QuoteResponse::Ok {
            recipient: recipient.clone(),
            selected_method: method,
            fee_sats: None,
            eta: None,
            reason: "Alias and direct handoff verified".into(),
            qr: payload,
            execution: None,
            wallet_hint: None,
        },
        expires_at,
    })
}

fn record(bundle: &mut ResolvedHandoffs, result: Result<ResolvedHandoff>) {
    match result {
        Ok(handoff) => bundle.candidates.push(handoff),
        Err(error) => bundle.rejected.push(format!("{error:#}")),
    }
}

async fn discover_ark(
    request: &AliasHandoffRequest<'_>,
    origin: &str,
    network: ArkNetwork,
) -> Result<(ArkAspDiscovery, PublicKey)> {
    ensure!(
        network != ArkNetwork::Bitcoin,
        "direct Ark handoffs require a test network"
    );
    ensure!(
        request.sender.ark_server.as_deref() == Some(origin),
        "sender and receiver use different ASP origins"
    );
    let discovery = LiveArkAspClient::new(origin, network)
        .get_asp_discovery()
        .await?;
    let key = discovery.info().pubkey.parse::<PublicKey>()?;
    ensure!(
        Some(key.x_only_public_key().0) == request.sender_ark_operator,
        "discovered ASP does not match the sender operator pin"
    );
    discovery.validate_vtxo_amount(request.amount_sats)?;
    Ok((discovery, key))
}

/// Resolve the public name with strict DNSSEC before preparing a direct handoff.
pub async fn resolve_dns_handoffs(request: &AliasHandoffRequest<'_>) -> Result<ResolvedHandoffs> {
    request.validate()?;
    let resolution = satspath_core::bip353::resolve_bip353(request.recipient).await?;
    prepare_dns_handoffs(request, &resolution).await
}

async fn prepare_dns_handoffs(
    request: &AliasHandoffRequest<'_>,
    resolution: &Bip353Resolution,
) -> Result<ResolvedHandoffs> {
    let (network, profile_network, ark_network) = request.validate()?;
    let name = parse_bip353_name(request.recipient)?;
    ensure!(
        name.dns_name
            .eq_ignore_ascii_case(&resolution.name.dns_name),
        "DNS result does not match the requested alias"
    );
    let as_of = now() as i64;
    resolution.require_fresh_dnssec_at(as_of)?;
    let expires_at = resolution
        .ttl_seconds
        .and_then(|ttl| resolution.resolved_at.checked_add(i64::from(ttl)))
        .and_then(|expiry| u64::try_from(expiry).ok())
        .context("DNS expiry unavailable")?;
    let recipient = QuoteRecipient {
        alias: request.recipient.to_owned(),
        verified: true,
        profile_signature_verified: false,
        identifier_verified: true,
        identifier_verification: "dnssec-bip353".into(),
        fingerprint: None,
    };
    let mut bundle = request.bundle();
    let parsed = parse_bip321(&resolution.bitcoin_uri)?;
    if request.sender.has_onchain && parsed.address.is_some() {
        let result = (|| {
            let address = resolution
                .onchain_address_at(request.amount_sats, network, as_of)?
                .to_string();
            let payload = format!("bitcoin:{address}?amount={}", fmt_btc(request.amount_sats));
            candidate(
                request,
                &recipient,
                PaymentMethod::Onchain {
                    label: "DNSSEC on-chain".into(),
                    network: profile_network,
                    address: Some(address),
                    silent_payment_pubkey: None,
                    pubkey_hint: None,
                    descriptor_hint: None,
                    address_list: Vec::new(),
                },
                payload,
                Some(expires_at),
            )
        })();
        record(&mut bundle, result);
    }
    if let (Some(origin), Some(address)) = (
        request.sender.ark_server.as_deref(),
        parsed
            .instructions
            .iter()
            .find_map(|instruction| match instruction {
                Bip321Instruction::ArkAddress { address } => Some(address),
                _ => None,
            }),
    ) {
        let result = async {
            let (discovery, pin) = discover_ark(request, origin, ark_network).await?;
            let payload = ark_handoff_from_bip353(
                resolution,
                request.amount_sats,
                ark_network,
                pin,
                &discovery,
            )?;
            let (_, _, output) = decode_ark_address(address)?;
            let method = PaymentMethod::Ark {
                label: "DNSSEC Ark".into(),
                server: origin.to_owned(),
                pubkey: output.public_key(Parity::Even).to_string(),
                opaque_uri: Some(address.clone()),
                vtxo_pointer: None,
                proof: None,
                expires_at: None,
            };
            candidate(request, &recipient, method, payload, Some(expires_at))
        }
        .await;
        record(&mut bundle, result);
    }
    Ok(bundle)
}

/// Resolve once and prepare each compatible handoff for a pinned signed profile.
pub async fn resolve_profile_handoffs(
    resolver: &(impl ProfileResolver + ?Sized),
    request: &AliasHandoffRequest<'_>,
    identity_pin: &str,
) -> Result<ResolvedHandoffs> {
    request.validate()?;
    satspath_core::validation::validate_compressed_pubkey(identity_pin)?;
    let signed = resolver.resolve_alias(request.recipient).await?;
    prepare_profile_handoffs(request, &signed, identity_pin, None, None).await
}

fn method_rail(method: &PaymentMethod) -> PaymentRail {
    match method {
        PaymentMethod::Onchain { .. } => PaymentRail::Onchain,
        PaymentMethod::Lightning { .. } | PaymentMethod::Bolt12(_) => PaymentRail::Lightning,
        PaymentMethod::Ark { .. } => PaymentRail::Ark,
    }
}

/// Prepare direct routes from a DNSSEC-authenticated signed profile. A refresh
/// only revalidates previous instructions, including the exact BOLT11 invoices.
pub async fn resolve_signed_dns_handoffs(
    resolver: &Bip353Resolver,
    request: &AliasHandoffRequest<'_>,
    previous: Option<&ResolvedHandoffs>,
) -> Result<ResolvedHandoffs> {
    request.validate()?;
    let (signed, dns_expiry) = resolver
        .resolve_profile_with_dns_expiry(request.recipient)
        .await?;
    prepare_profile_handoffs(
        request,
        &signed,
        &signed.profile.identity_pubkey,
        Some(dns_expiry),
        previous,
    )
    .await
}

async fn prepare_profile_handoffs(
    request: &AliasHandoffRequest<'_>,
    signed: &SignedPaymentProfile,
    identity_pin: &str,
    dns_expiry: Option<u64>,
    previous: Option<&ResolvedHandoffs>,
) -> Result<ResolvedHandoffs> {
    let (_, _, ark_network) = request.validate()?;
    let profile = &signed.profile;
    let dns_profile = dns_expiry.is_some();
    ensure!(
        canonical_identifier(profile.alias.trim().trim_start_matches('₿'))
            == canonical_identifier(request.recipient)
            && profile.identity_pubkey.eq_ignore_ascii_case(identity_pin),
        "profile does not match the requested alias and identity pin"
    );
    ensure!(
        satspath_core::crypto::verify_signed_profile(signed)?,
        "invalid profile signature"
    );
    ensure!(!profile.revoked, "profile revoked");
    satspath_core::crypto::check_profile_expiry(profile)?;
    satspath_core::validation::validate_public_profile(profile)?;
    let allowed = verified_method_descriptors(signed).await;
    let recipient = QuoteRecipient {
        alias: if dns_profile {
            request.recipient.to_owned()
        } else {
            profile.alias.clone()
        },
        verified: true,
        profile_signature_verified: true,
        identifier_verified: true,
        identifier_verification: if dns_profile {
            "dnssec-signed-profile"
        } else {
            "pinned-profile"
        }
        .into(),
        fingerprint: Some(satspath_core::crypto::fingerprint_pubkey(identity_pin)?),
    };
    let mut bundle = request.bundle();
    if dns_profile {
        for rail in [
            PaymentRail::Onchain,
            PaymentRail::Lightning,
            PaymentRail::Ark,
        ] {
            if !profile
                .methods
                .iter()
                .any(|method| method_rail(method) == rail)
            {
                bundle
                    .rejected
                    .push(format!("{}: recipient has no method", rail.as_str()));
            }
        }
    }
    for method in &profile.methods {
        let rail = method_rail(method).as_str();
        let descriptor = method.ownership_descriptor();
        if !allowed.contains(&descriptor) {
            if dns_profile {
                bundle
                    .rejected
                    .push(format!("{rail}: missing or invalid method proof"));
            }
            continue;
        }
        let mut expires_at = profile
            .expires_at
            .into_iter()
            .chain(dns_expiry.map(|v| v as i64))
            .min();
        if let Some(verification) = profile
            .method_verifications
            .iter()
            .find(|verification| verification.method_descriptor == descriptor)
        {
            if let VerificationStatus::Verified {
                verified_at,
                expires_at: proof_expiry,
                ..
            } = verification.status
            {
                if verified_at > now() as i64 {
                    if dns_profile {
                        bundle
                            .rejected
                            .push(format!("{rail}: method proof is not valid yet"));
                    }
                    continue;
                }
                expires_at = expires_at.into_iter().chain(proof_expiry).min();
            }
        }

        let old = previous.and_then(|bundle| {
            bundle
                .candidates
                .iter()
                .find_map(|candidate| match &candidate.handoff {
                    QuoteResponse::Ok {
                        recipient: old_recipient,
                        selected_method,
                        qr,
                        ..
                    } if old_recipient.fingerprint == recipient.fingerprint
                        && selected_method == method =>
                    {
                        Some((qr.as_str(), candidate.expires_at))
                    }
                    _ => None,
                })
        });
        if previous.is_some() && old.is_none() {
            bundle
                .rejected
                .push(format!("{rail}: payment instruction changed"));
            continue;
        }
        if let Some((_, expiry)) = old {
            expires_at = expires_at.into_iter().chain(expiry.map(|v| v as i64)).min();
        }
        let result = match method {
            PaymentMethod::Onchain {
                silent_payment_pubkey: None,
                ..
            } if request.sender.has_onchain => {
                crate::build_qr_payload(method, request.amount_sats).map_err(anyhow::Error::from)
            }
            PaymentMethod::Onchain { .. } if dns_profile && request.sender.has_onchain => Err(
                anyhow::anyhow!("this route requires Silent Payments support"),
            ),
            PaymentMethod::Lightning { .. } if request.sender.has_lightning => match old {
                Some((invoice, _)) => Ok(invoice.to_owned()),
                None => {
                    fetch_verified_method_invoice(method, request.amount_sats, request.network)
                        .await
                }
            },
            PaymentMethod::Ark {
                server,
                opaque_uri: Some(address),
                expires_at: method_expiry,
                ..
            } if request.sender.ark_server.as_deref() == Some(server)
                || (dns_profile && request.sender.ark_server.is_some()) =>
            {
                expires_at = expires_at.into_iter().chain(*method_expiry).min();
                async {
                    let (_, operator, _) = decode_ark_address(address)?;
                    ensure!(
                        Some(operator) == request.sender_ark_operator,
                        "payer and receiver use different Ark operators"
                    );
                    let (discovery, _) = discover_ark(request, server, ark_network).await?;
                    build_qr_payload_with_ark_asp(
                        method,
                        request.amount_sats,
                        request.network,
                        discovery.info(),
                    )
                }
                .await
            }
            _ if dns_profile => Err(anyhow::anyhow!("payer wallet does not support this rail")),
            _ => continue,
        };
        record(
            &mut bundle,
            result
                .and_then(|payload| {
                    ensure!(
                        old.is_none_or(|(qr, _)| qr == payload),
                        "payment instruction changed"
                    );
                    candidate(
                        request,
                        &recipient,
                        method.clone(),
                        payload,
                        expires_at.map(|expiry| expiry.max(0) as u64),
                    )
                })
                .with_context(|| rail.to_string()),
        );
    }
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::{Address, CompressedPublicKey};
    use satspath_core::{
        crypto::sign_profile,
        ownership::{build_signature_attestation, ProofType},
        PaymentProfile,
    };

    #[tokio::test]
    async fn pinned_profile_prepares_only_current_owned_matching_handoffs() {
        let secp = Secp256k1::new();
        let owner = SecretKey::from_slice(&[7; 32]).unwrap();
        let identity = SecretKey::from_slice(&[8; 32]).unwrap();
        let pin = PublicKey::from_secret_key(&secp, &identity).to_string();
        let wrong_pin = PublicKey::from_secret_key(&secp, &owner).to_string();
        let address = Address::p2wpkh(
            &CompressedPublicKey(PublicKey::from_secret_key(&secp, &owner)),
            Network::Regtest,
        )
        .to_string();
        let mut profile: PaymentProfile = serde_json::from_value(serde_json::json!({
            "alias": "alice@example.com",
            "identity_pubkey": pin,
            "updated_at": now() - 5,
            "methods": [{
                "type": "Onchain", "label": "Regtest", "network": "Regtest", "address": address
            }],
        }))
        .unwrap();
        let expiry = now() + 3600;
        profile.method_verifications.push(
            build_signature_attestation(
                &profile.methods[0],
                &pin,
                ProofType::OnchainAddressSignature,
                &owner,
                now() as i64 - 5,
                Some(expiry as i64),
            )
            .unwrap(),
        );
        let signed = sign_profile(profile, &identity).unwrap();
        let sender = SenderCapabilities {
            has_onchain: true,
            ..Default::default()
        };
        let mut request = AliasHandoffRequest {
            recipient: "alice@example.com",
            network: "regtest",
            amount_sats: 1_000,
            sender: &sender,
            sender_ark_operator: None,
        };
        assert!(
            prepare_profile_handoffs(&request, &signed, &wrong_pin, None, None)
                .await
                .is_err()
        );
        let result = prepare_profile_handoffs(&request, &signed, &pin, None, None)
            .await
            .unwrap();
        assert_eq!(result.candidates.len(), 1);
        assert_eq!(result.candidates[0].expires_at, Some(expiry));
        assert!(
            matches!(&result.candidates[0].handoff, QuoteResponse::Ok { qr, .. }
            if qr == &format!("bitcoin:{address}?amount=0.00001000"))
        );
        let dns_expiry = now() + 120;
        let original = prepare_profile_handoffs(&request, &signed, &pin, Some(dns_expiry), None)
            .await
            .unwrap();
        assert_eq!(original.candidates[0].expires_at, Some(dns_expiry));
        let refreshed = prepare_profile_handoffs(
            &request,
            &signed,
            &pin,
            Some(dns_expiry + 100),
            Some(&original),
        )
        .await
        .unwrap();
        assert_eq!(refreshed.candidates[0].expires_at, Some(dns_expiry));
        let sender_without_onchain = SenderCapabilities::default();
        request.sender = &sender_without_onchain;
        let no_common = prepare_profile_handoffs(&request, &signed, &pin, Some(dns_expiry), None)
            .await
            .unwrap();
        assert!(no_common.candidates.is_empty());
        assert!(no_common
            .rejected
            .iter()
            .any(|reason| reason.contains("payer wallet does not support")));
        request.sender = &sender;
        request.network = "bitcoin";
        let wrong_network = prepare_profile_handoffs(&request, &signed, &pin, None, None)
            .await
            .unwrap();
        assert!(wrong_network.candidates.is_empty());
        assert_eq!(wrong_network.rejected.len(), 1);
    }
}
