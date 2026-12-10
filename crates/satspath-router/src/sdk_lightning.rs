//! Amount-bound Lightning Address handoffs for the native SDK.

use bitcoin::Network;
use satspath_core::{
    sdk_handoff::{HandoffError, HandoffRequest, PreparedHandoff},
    sdk_lightning::lightning_handoff_terms_at,
    PaymentMethod, ProfileResolver, SatsPathError, SignedPaymentProfile,
};
use std::future::Future;

use crate::lightning::{fetch_lightning_ownership_page, fetch_verified_method_invoice};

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
    let now = || chrono::Utc::now().timestamp();
    let terms = lightning_handoff_terms_at(request, signed, identity_pin, receiver_pin, now())?;
    let network = match request.network {
        Network::Bitcoin => "mainnet",
        Network::Testnet => "testnet",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
        _ => return Err(HandoffError::UnsupportedRail(request.rail)),
    };
    let body = fetch_proof(terms.ownership_url().to_owned())
        .await
        .map_err(|error| {
            HandoffError::Resolution(SatsPathError::NetworkError(error.to_string()))
        })?;
    let verified = terms.verify_ownership_at(&body, now())?;
    let payload = fetch_invoice(verified.method().clone(), request.amount_sats, network)
        .await
        .map_err(|error| {
            HandoffError::Rejected(SatsPathError::InvalidPaymentPointer(error.to_string()))
        })?;
    verified.finish_at(payload, now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lightning_tests::bound_invoice;
    use lightning_invoice::Currency;
    use satspath_core::{crypto::sign_profile, ownership::attach_well_known_proof, PaymentProfile};
    use satspath_core::{
        ownership::{ProofType, VerificationStatus},
        sdk_handoff::{HandoffProof, HandoffRail},
        sdk_lightning::{lightning_ownership_body, lightning_ownership_url},
    };
    use secp256k1::PublicKey;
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
