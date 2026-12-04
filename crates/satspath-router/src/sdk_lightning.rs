//! Amount-bound Lightning Address handoffs for the native SDK.

use bitcoin::Network;
use lightning_invoice::Bolt11Invoice;
use satspath_core::{
    ownership::{OwnershipProof, ProofType, VerificationStatus},
    sdk_handoff::{
        validate_pinned_profile_at, HandoffError, HandoffProof, HandoffRail, HandoffRequest,
        PreparedHandoff,
    },
    PaymentMethod, ProfileResolver, SatsPathError, SignedPaymentProfile,
};
use secp256k1::PublicKey;
use std::future::Future;

use crate::lightning::{
    fetch_lightning_ownership_page, fetch_verified_method_invoice, lightning_ownership_body,
    lightning_ownership_url,
};

/// Resolve a pinned profile, refresh the receiver proof, and fetch its exact BOLT11 invoice.
pub async fn resolve_lightning_handoff(
    resolver: &impl ProfileResolver,
    request: &HandoffRequest,
    identity_pin: &str,
    receiver_pin: &str,
) -> Result<PreparedHandoff, HandoffError> {
    let signed = resolver
        .resolve_alias(&request.alias)
        .await
        .map_err(HandoffError::Resolution)?;
    prepare_lightning_handoff(request, &signed, identity_pin, receiver_pin).await
}

/// Prepare a Lightning handoff from an already resolved profile and independent pins.
pub async fn prepare_lightning_handoff(
    request: &HandoffRequest,
    signed: &SignedPaymentProfile,
    identity_pin: &str,
    receiver_pin: &str,
) -> Result<PreparedHandoff, HandoffError> {
    prepare_with(
        request,
        signed,
        identity_pin,
        receiver_pin,
        fetch_lightning_ownership_page,
        |method, amount, network| async move {
            fetch_verified_method_invoice(&method, amount, network).await
        },
    )
    .await
}

async fn prepare_with<Proof, ProofFuture, Invoice, InvoiceFuture>(
    request: &HandoffRequest,
    signed: &SignedPaymentProfile,
    identity_pin: &str,
    receiver_pin: &str,
    fetch_proof: Proof,
    fetch_invoice: Invoice,
) -> Result<PreparedHandoff, HandoffError>
where
    Proof: FnOnce(String) -> ProofFuture,
    ProofFuture: Future<Output = anyhow::Result<String>>,
    Invoice: FnOnce(PaymentMethod, u64, &'static str) -> InvoiceFuture,
    InvoiceFuture: Future<Output = anyhow::Result<String>>,
{
    use SatsPathError::{InvalidPaymentPointer, InvalidPublicKey, OwnershipProofInvalid};
    let now = chrono::Utc::now().timestamp();
    if request.rail != HandoffRail::Lightning {
        return Err(HandoffError::UnsupportedRail(request.rail));
    }
    let alias = validate_pinned_profile_at(request, signed, identity_pin, now)?;
    let network = match request.network {
        Network::Bitcoin => "mainnet",
        Network::Testnet => "testnet",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
        _ => {
            return Err(HandoffError::InvalidRequest(InvalidPaymentPointer(
                "unsupported BOLT11 network".into(),
            )));
        }
    };
    satspath_core::validation::validate_compressed_pubkey(receiver_pin)
        .map_err(HandoffError::InvalidRequest)?;
    let receiver = receiver_pin
        .parse::<PublicKey>()
        .map_err(|error| HandoffError::InvalidRequest(InvalidPublicKey(error.to_string())))?;
    let profile = &signed.profile;
    let mut methods = profile.methods.iter().filter(|method| matches!(
        method,
        PaymentMethod::Lightning {
            lightning_address: Some(_), receiver_pubkey: Some(key), lnurl: None, bolt12: None, ..
        } if key.parse::<PublicKey>().ok() == Some(receiver)
    ));
    let method = methods
        .next()
        .filter(|_| methods.next().is_none())
        .ok_or_else(|| {
            HandoffError::Rejected(InvalidPaymentPointer(
                "profile must have exactly one Lightning Address for the receiver pin".into(),
            ))
        })?;
    let descriptor = method.ownership_descriptor();
    let mut proofs = profile
        .method_verifications
        .iter()
        .filter(|proof| proof.method_descriptor == descriptor);
    let invalid_proof = || {
        HandoffError::Rejected(OwnershipProofInvalid(
            "Lightning method requires one current receiver-bound well-known proof".into(),
        ))
    };
    let verification = proofs
        .next()
        .filter(|_| proofs.next().is_none())
        .ok_or_else(invalid_proof)?;
    let VerificationStatus::Verified {
        proof_type: ProofType::LightningAddressChallenge,
        verified_at,
        expires_at,
        proof: OwnershipProof::WellKnownChallenge { url, nonce, .. },
    } = &verification.status
    else {
        return Err(invalid_proof());
    };
    if *verified_at > now || !lightning_ownership_url(method).is_ok_and(|expected| expected == *url)
    {
        return Err(invalid_proof());
    }
    let validity = profile.expires_at.into_iter().chain(*expires_at).min();
    let check_freshness = |time| {
        if validity.is_some_and(|expiry| time >= expiry) {
            Err(HandoffError::Rejected(SatsPathError::OwnershipProofExpired))
        } else {
            Ok(())
        }
    };
    check_freshness(now)?;
    let body = fetch_proof(url.clone()).await.map_err(|error| {
        HandoffError::Resolution(SatsPathError::NetworkError(error.to_string()))
    })?;
    if !lightning_ownership_body(method, &profile.identity_pubkey, nonce)
        .is_ok_and(|expected| expected == body)
    {
        return Err(invalid_proof());
    }
    let now = chrono::Utc::now().timestamp();
    check_freshness(now)?;
    satspath_core::verify_method_verification(
        method,
        &profile.identity_pubkey,
        verification,
        now,
        Some(&body),
    )
    .map_err(HandoffError::Rejected)?;
    let rejected =
        |error: anyhow::Error| HandoffError::Rejected(InvalidPaymentPointer(error.to_string()));
    let payload = fetch_invoice(method.clone(), request.amount_sats, network)
        .await
        .map_err(rejected)?;
    let now = chrono::Utc::now().timestamp();
    check_freshness(now)?;
    crate::handoff::validate_payload_at(
        method,
        &payload,
        network,
        Some(request.amount_sats),
        now as u64,
    )
    .map_err(rejected)?;
    let invoice_expiry = payload
        .parse::<Bolt11Invoice>()
        .map_err(|error| HandoffError::Rejected(InvalidPaymentPointer(error.to_string())))?
        .expires_at()
        .and_then(|expiry| i64::try_from(expiry.as_secs()).ok())
        .ok_or_else(|| {
            HandoffError::Rejected(InvalidPaymentPointer("invalid invoice expiry".into()))
        })?;
    Ok(PreparedHandoff {
        alias,
        amount_sats: request.amount_sats,
        network: request.network,
        rail: HandoffRail::Lightning,
        payment_uri: payload,
        proof: HandoffProof::SignedProfile {
            identity_pubkey: profile.identity_pubkey.clone(),
            expires_at: Some(validity.map_or(invoice_expiry, |expiry| expiry.min(invoice_expiry))),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lightning_tests::bound_invoice;
    use lightning_invoice::Currency;
    use satspath_core::{crypto::sign_profile, ownership::attach_well_known_proof, PaymentProfile};
    use secp256k1::{Secp256k1, SecretKey};

    async fn with_fixtures(
        request: &HandoffRequest,
        signed: &SignedPaymentProfile,
        identity_pin: &str,
        receiver_pin: &str,
        body: String,
        invoice: String,
    ) -> Result<PreparedHandoff, HandoffError> {
        prepare_with(
            request,
            signed,
            identity_pin,
            receiver_pin,
            |_| async move { Ok(body) },
            |_, _, _| async move { Ok(invoice) },
        )
        .await
    }

    #[tokio::test]
    async fn lightning_handoff_pins_proof_invoice_and_expiry() {
        // Opt in to checking a fresh invoice emitted by a real Signet node.
        // HTTPS responses in this test are in-process fixtures in both modes.
        let (invoice, receiver) = match std::env::var("SATSPATH_SDK_SIGNET_INVOICE") {
            Ok(invoice) => (
                invoice,
                std::env::var("SATSPATH_SDK_SIGNET_RECEIVER_KEY").unwrap(),
            ),
            Err(_) => bound_invoice(Currency::Signet, 2_500, false),
        };
        let identity_secret = SecretKey::from_slice(&[7; 32]).unwrap();
        let identity = PublicKey::from_secret_key(&Secp256k1::new(), &identity_secret).to_string();
        let now = chrono::Utc::now().timestamp();
        let mut profile: PaymentProfile = serde_json::from_value(serde_json::json!({
            "alias": "fixture@example.com",
            "identity_pubkey": identity,
            "updated_at": now - 10,
            "expires_at": now + 60,
            "methods": [{
                "type": "Lightning",
                "label": "Signet",
                "lightning_address": "fixture@example.com",
                "receiver_pubkey": receiver,
            }],
        }))
        .unwrap();
        let method = &profile.methods[0];
        let nonce = "ab".repeat(16);
        let body = lightning_ownership_body(method, &identity, &nonce).unwrap();
        let url = lightning_ownership_url(method).unwrap();
        let expiry = now + 30;
        profile.method_verifications.push(
            attach_well_known_proof(
                method,
                &identity,
                ProofType::LightningAddressChallenge,
                &url,
                &nonce,
                &body,
                now - 10,
                Some(expiry),
            )
            .unwrap(),
        );
        let signed = sign_profile(profile.clone(), &identity_secret).unwrap();
        let request = HandoffRequest {
            alias: profile.alias.clone(),
            amount_sats: 2_500,
            network: Network::Signet,
            rail: HandoffRail::Lightning,
        };
        let handoff = with_fixtures(
            &request,
            &signed,
            &identity,
            &receiver,
            body.clone(),
            invoice.clone(),
        )
        .await
        .unwrap();
        assert_eq!(handoff.amount_sats, 2_500);
        assert_eq!(handoff.payment_uri, invoice);
        assert_eq!(
            handoff.proof,
            HandoffProof::SignedProfile {
                identity_pubkey: identity.clone(),
                expires_at: Some(expiry),
            }
        );

        for (amount, network, pin, proof_body) in [
            (2_501, Network::Signet, &receiver, body.clone()),
            (2_500, Network::Testnet, &receiver, body.clone()),
            (2_500, Network::Signet, &identity, body.clone()),
            (
                2_500,
                Network::Signet,
                &receiver,
                "unrelated ownership page".into(),
            ),
        ] {
            let request = HandoffRequest {
                amount_sats: amount,
                network,
                ..request.clone()
            };
            assert!(with_fixtures(
                &request,
                &signed,
                &identity,
                pin,
                proof_body,
                invoice.clone()
            )
            .await
            .is_err());
        }
        let VerificationStatus::Verified { expires_at, .. } =
            &mut profile.method_verifications[0].status
        else {
            panic!("expected a verified proof");
        };
        *expires_at = Some(now - 1);
        let stale = sign_profile(profile, &identity_secret).unwrap();
        assert!(matches!(
            with_fixtures(&request, &stale, &identity, &receiver, body, invoice).await,
            Err(HandoffError::Rejected(SatsPathError::OwnershipProofExpired))
        ));
    }
}
