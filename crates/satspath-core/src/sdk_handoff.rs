//! Shared typed output for native and browser payment handoffs.

use bitcoin::Network;
use serde::{Deserialize, Serialize};

use crate::{
    bip353::parse_bip353_name,
    ownership::{
        ownership_challenge_message, verify_onchain_signature, ProofType, VerificationStatus,
    },
    privacy::canonical_identifier,
    Bip353Resolution, BitcoinNetwork, PaymentMethod, SatsPathError, SignedPaymentProfile,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffRail {
    Onchain,
    SilentPayment,
    Lightning,
    Ark,
    Bolt12,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffRequest<N = Network> {
    pub alias: String,
    pub amount_sats: u64,
    pub network: N,
    pub rail: HandoffRail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedHandoff<N = Network> {
    pub alias: String,
    pub amount_sats: u64,
    pub network: N,
    pub rail: HandoffRail,
    pub payment_uri: String,
    pub proof: HandoffProof,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum HandoffProof {
    Dnssec {
        dns_name: String,
        expires_at: i64,
    },
    SignedProfile {
        identity_pubkey: String,
        expires_at: Option<i64>,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum HandoffError {
    #[error("handoff request failed: {0}")]
    InvalidRequest(#[source] SatsPathError),
    #[error("resolution failed: {0}")]
    Resolution(#[source] SatsPathError),
    #[error("handoff rejected: {0}")]
    Rejected(#[source] SatsPathError),
    #[error("handoff rail is unsupported for this resolution: {0:?}")]
    UnsupportedRail(HandoffRail),
}

/// Check the alias, identity pin, signature, and validity window shared by profile handoffs.
pub fn validate_pinned_profile_at(
    request: &HandoffRequest,
    signed: &SignedPaymentProfile,
    expected_identity_pubkey: &str,
    now: i64,
) -> Result<String, HandoffError> {
    let rejected =
        |reason: &str| HandoffError::Rejected(SatsPathError::InvalidPaymentPointer(reason.into()));
    crate::validation::validate_amount_sats(request.amount_sats)
        .map_err(HandoffError::InvalidRequest)?;
    crate::privacy::validate_ascii_identifier(&request.alias)
        .map_err(HandoffError::InvalidRequest)?;
    crate::validation::validate_compressed_pubkey(expected_identity_pubkey)
        .map_err(HandoffError::InvalidRequest)?;
    let profile = &signed.profile;
    let alias = canonical_identifier(&request.alias);
    if alias.is_empty()
        || alias != canonical_identifier(&profile.alias)
        || !profile
            .identity_pubkey
            .eq_ignore_ascii_case(expected_identity_pubkey)
    {
        return Err(rejected(
            "signed profile does not match the requested alias and identity pin",
        ));
    }
    if profile.revoked
        || profile.expires_at.is_some_and(|expiry| now >= expiry)
        || !crate::crypto::verify_signed_profile(signed).map_err(HandoffError::Rejected)?
    {
        return Err(rejected(
            "profile signature failed or profile is expired or revoked",
        ));
    }
    Ok(alias)
}

/// Prepare a standard on-chain handoff from a pinned profile and address signature.
pub fn prepare_signed_profile_handoff_at(
    request: &HandoffRequest,
    signed: &SignedPaymentProfile,
    expected_identity_pubkey: &str,
    now: i64,
) -> Result<PreparedHandoff, HandoffError> {
    if request.rail != HandoffRail::Onchain {
        return Err(HandoffError::UnsupportedRail(request.rail));
    }
    let alias = validate_pinned_profile_at(request, signed, expected_identity_pubkey, now)?;
    let profile = &signed.profile;
    let rejected =
        |reason: &str| HandoffError::Rejected(SatsPathError::InvalidPaymentPointer(reason.into()));
    let network = match request.network {
        Network::Bitcoin => BitcoinNetwork::Mainnet,
        Network::Testnet => BitcoinNetwork::Testnet,
        Network::Signet => BitcoinNetwork::Signet,
        Network::Regtest => BitcoinNetwork::Regtest,
        _ => return Err(rejected("unsupported signed-profile handoff network")),
    };
    let (address, method_expiry) = profile
        .methods
        .iter()
        .find_map(|method| {
            let PaymentMethod::Onchain {
                address: Some(address),
                silent_payment_pubkey: None,
                network: method_network,
                ..
            } = method
            else {
                return None;
            };
            if *method_network != network {
                return None;
            }
            let descriptor = method.ownership_descriptor();
            let mut proofs = profile
                .method_verifications
                .iter()
                .filter(|proof| proof.method_descriptor == descriptor);
            let VerificationStatus::Verified {
                proof_type: ProofType::OnchainAddressSignature,
                verified_at,
                expires_at,
                proof,
            } = &proofs.next()?.status
            else {
                return None;
            };
            if proofs.next().is_some()
                || *verified_at > now
                || expires_at.is_some_and(|expiry| now >= expiry)
            {
                return None;
            }
            let challenge =
                ownership_challenge_message(&profile.identity_pubkey, &descriptor, *verified_at);
            verify_onchain_signature(method, &challenge, proof).ok()?;
            Some((address, *expires_at))
        })
        .ok_or_else(|| {
            rejected(
                "signed profile has no independently verified on-chain method for this network",
            )
        })?;
    let address = satspath_handoff::onchain_handoff_address(address, request.network)
        .map_err(|error| rejected(&error))?;
    Ok(PreparedHandoff {
        alias,
        amount_sats: request.amount_sats,
        network: request.network,
        rail: request.rail,
        payment_uri: format!(
            "bitcoin:{address}?amount={}",
            satspath_handoff::format_btc_amount(request.amount_sats)
        ),
        proof: HandoffProof::SignedProfile {
            identity_pubkey: profile.identity_pubkey.clone(),
            expires_at: profile.expires_at.into_iter().chain(method_expiry).min(),
        },
    })
}

/// Resolve a signed profile with the caller's resolver and verify its pin.
#[cfg(feature = "std")]
pub async fn resolve_signed_profile_handoff(
    resolver: &impl crate::ProfileResolver,
    request: &HandoffRequest,
    expected_identity_pubkey: &str,
) -> Result<PreparedHandoff, HandoffError> {
    let signed = resolver
        .resolve_alias(&request.alias)
        .await
        .map_err(HandoffError::Resolution)?;
    prepare_signed_profile_handoff_at(
        request,
        &signed,
        expected_identity_pubkey,
        chrono::Utc::now().timestamp(),
    )
}

/// Bind a trusted DNSSEC resolution to the request and comparison time.
pub fn prepare_bip353_handoff_at(
    request: &HandoffRequest,
    resolution: &Bip353Resolution,
    now: i64,
) -> Result<PreparedHandoff, HandoffError> {
    let name = parse_bip353_name(&request.alias).map_err(HandoffError::InvalidRequest)?;
    if !name
        .dns_name
        .eq_ignore_ascii_case(&resolution.name.dns_name)
    {
        return Err(HandoffError::Rejected(SatsPathError::Bip353(
            "DNS resolution does not match the requested alias".into(),
        )));
    }
    let amount = satspath_handoff::format_btc_amount(request.amount_sats);
    let payment_uri = match request.rail {
        HandoffRail::Onchain => {
            let address = resolution
                .onchain_address_at(request.amount_sats, request.network, now)
                .map_err(HandoffError::Rejected)?;
            format!("bitcoin:{address}?amount={amount}")
        }
        HandoffRail::SilentPayment => {
            let address = resolution
                .silent_payment_address_at(request.amount_sats, request.network, now)
                .map_err(HandoffError::Rejected)?;
            format!("bitcoin:?sp={address}&amount={amount}")
        }
        HandoffRail::Lightning | HandoffRail::Ark | HandoffRail::Bolt12 => {
            return Err(HandoffError::UnsupportedRail(request.rail));
        }
    };
    let expires_at = resolution.expires_at().ok_or_else(|| {
        HandoffError::Rejected(SatsPathError::Bip353("DNS expiry unavailable".into()))
    })?;
    Ok(PreparedHandoff {
        alias: name.display,
        amount_sats: request.amount_sats,
        network: request.network,
        rail: request.rail,
        payment_uri,
        proof: HandoffProof::Dnssec {
            dns_name: name.dns_name,
            expires_at,
        },
    })
}

/// Resolve the requested public name, then prepare a typed handoff.
#[cfg(feature = "std")]
pub async fn resolve_bip353_handoff(
    request: &HandoffRequest,
) -> Result<PreparedHandoff, HandoffError> {
    if !matches!(
        request.rail,
        HandoffRail::Onchain | HandoffRail::SilentPayment
    ) {
        return Err(HandoffError::UnsupportedRail(request.rail));
    }
    crate::validation::validate_amount_sats(request.amount_sats)
        .map_err(HandoffError::InvalidRequest)?;
    let resolution = crate::bip353::resolve_bip353(&request.alias)
        .await
        .map_err(HandoffError::Resolution)?;
    prepare_bip353_handoff_at(request, &resolution, chrono::Utc::now().timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_dns_handoff_binds_alias_amount_network_and_proof_expiry() {
        let mut request = HandoffRequest {
            alias: "alice@example.com".into(),
            amount_sats: 21_000,
            network: Network::Bitcoin,
            rail: HandoffRail::Onchain,
        };
        let resolution = Bip353Resolution {
            name: parse_bip353_name(&request.alias).unwrap(),
            bitcoin_uri: "bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq?amount=0.00021000"
                .into(),
            dnssec_validated: true,
            ttl_seconds: Some(30),
            resolved_at: 100,
            warnings: vec![],
        };
        assert_eq!(
            serde_json::to_value(prepare_bip353_handoff_at(&request, &resolution, 129).unwrap())
                .unwrap(),
            serde_json::json!({
                "alias": "₿alice@example.com",
                "amount_sats": 21000,
                "network": "bitcoin",
                "rail": "onchain",
                "payment_uri": resolution.bitcoin_uri,
                "proof": {
                    "source": "dnssec",
                    "dns_name": "alice.user._bitcoin-payment.example.com",
                    "expires_at": 130,
                },
            }),
        );
        assert!(prepare_bip353_handoff_at(&request, &resolution, 130).is_err());
        request.amount_sats = 21_001;
        assert!(prepare_bip353_handoff_at(&request, &resolution, 129).is_err());
        request.amount_sats = 21_000;
        request.alias = "bob@example.com".into();
        assert!(prepare_bip353_handoff_at(&request, &resolution, 129).is_err());
    }

    #[test]
    fn signed_profile_handoff_requires_identity_pin_and_current_method_proof() {
        use crate::{
            crypto::sign_profile,
            ownership::{build_signature_attestation, ProofType},
            PaymentProfile,
        };
        use bitcoin::{Address, CompressedPublicKey};
        use secp256k1::{PublicKey, Secp256k1, SecretKey};

        let secp = Secp256k1::new();
        let identity = SecretKey::from_slice(&[7; 32]).unwrap();
        let owner = SecretKey::from_slice(&[8; 32]).unwrap();
        let identity_pubkey = PublicKey::from_secret_key(&secp, &identity).to_string();
        let address = Address::p2wpkh(
            &CompressedPublicKey(PublicKey::from_secret_key(&secp, &owner)),
            Network::Regtest,
        )
        .to_string();
        let mut profile: PaymentProfile = serde_json::from_value(serde_json::json!({
            "alias": "alice@example.com", "identity_pubkey": identity_pubkey,
            "updated_at": 100, "expires_at": 200,
            "methods": [{ "type": "Onchain", "label": "Regtest", "network": "Regtest", "address": address }],
        })).unwrap();
        let request = HandoffRequest {
            alias: profile.alias.clone(),
            amount_sats: 1_000,
            network: Network::Regtest,
            rail: HandoffRail::Onchain,
        };
        let unsigned_method = sign_profile(profile.clone(), &identity).unwrap();
        assert!(prepare_signed_profile_handoff_at(
            &request,
            &unsigned_method,
            &identity_pubkey,
            119
        )
        .is_err());
        profile.method_verifications.push(
            build_signature_attestation(
                &profile.methods[0],
                &identity_pubkey,
                ProofType::OnchainAddressSignature,
                &owner,
                100,
                Some(120),
            )
            .unwrap(),
        );
        let signed = sign_profile(profile.clone(), &identity).unwrap();
        let handoff =
            prepare_signed_profile_handoff_at(&request, &signed, &identity_pubkey, 119).unwrap();
        assert_eq!(
            handoff.proof,
            HandoffProof::SignedProfile {
                identity_pubkey: identity_pubkey.clone(),
                expires_at: Some(120),
            }
        );
        assert!(
            prepare_signed_profile_handoff_at(&request, &signed, &identity_pubkey, 120).is_err()
        );
        assert!(
            prepare_signed_profile_handoff_at(&request, &signed, &identity_pubkey, 99).is_err()
        );
        let wrong_pin = PublicKey::from_secret_key(&secp, &owner).to_string();
        assert!(prepare_signed_profile_handoff_at(&request, &signed, &wrong_pin, 119).is_err());
        let mut other_identity = profile.clone();
        other_identity.identity_pubkey = wrong_pin.clone();
        let valid_other_signature = sign_profile(other_identity, &owner).unwrap();
        assert!(crate::crypto::verify_signed_profile(&valid_other_signature).unwrap());
        assert!(prepare_signed_profile_handoff_at(
            &request,
            &valid_other_signature,
            &identity_pubkey,
            119
        )
        .is_err());

        let mut changed = signed.clone();
        changed.profile.updated_at ^= 1;
        assert!(
            prepare_signed_profile_handoff_at(&request, &changed, &identity_pubkey, 119).is_err()
        );

        for rail in [HandoffRail::Lightning, HandoffRail::SilentPayment] {
            let strict = HandoffRequest {
                rail,
                ..request.clone()
            };
            assert!(matches!(
                prepare_signed_profile_handoff_at(&strict, &signed, &identity_pubkey, 119),
                Err(HandoffError::UnsupportedRail(actual)) if actual == rail
            ));
        }

        profile
            .method_verifications
            .push(profile.method_verifications[0].clone());
        let duplicate_proof = sign_profile(profile, &identity).unwrap();
        assert!(prepare_signed_profile_handoff_at(
            &request,
            &duplicate_proof,
            &identity_pubkey,
            119
        )
        .is_err());
    }
}
