#![cfg(feature = "std")]

use anyhow::{ensure, Context, Result};
use rand::{rngs::OsRng, RngCore};
use satspath_core::{
    crypto::{generate_identity_keypair, sign_profile},
    ownership::{attach_well_known_proof, ProofType},
    privacy::canonical_identifier,
    HttpResolver, PaymentMethod, PaymentProfile, ProfileResolver,
};
use satspath_router::lightning::{
    fetch_verified_method_invoice, lightning_ownership_body, lightning_ownership_url,
    verified_method_descriptors,
};
use std::path::PathBuf;

#[test]
#[ignore = "generates the signed profile for the disposable public Signet fixture"]
fn write_public_signet_fixture() -> Result<()> {
    let alias = std::env::var("SATSPATH_LIVE_LIGHTNING_ALIAS")?;
    let receiver =
        std::env::var("SATSPATH_LIVE_LIGHTNING_RECEIVER_KEY")?.parse::<secp256k1::PublicKey>()?;
    let output = PathBuf::from(
        std::env::var_os("SATSPATH_SIGNET_FIXTURE_DIR").context("fixture directory missing")?,
    );
    let name = satspath_core::bip353::parse_bip353_name(&alias)?;
    ensure!(name.user == "signet-ln");

    let identity = generate_identity_keypair();
    let public_key = identity.public_key.to_string();
    let now = chrono::Utc::now().timestamp();
    let expiry = now + 1_800;
    let mut profile: PaymentProfile = serde_json::from_value(serde_json::json!({
        "alias": alias,
        "identity_pubkey": public_key,
        "updated_at": now,
        "expires_at": expiry,
        "methods": [{
            "type": "Lightning",
            "label": "Signet test",
            "lightning_address": alias,
            "receiver_pubkey": receiver.to_string(),
        }],
    }))?;

    let mut nonce = [0; 16];
    OsRng.fill_bytes(&mut nonce);
    let nonce = hex::encode(nonce);
    let method = &profile.methods[0];
    let url = lightning_ownership_url(method)?;
    let body = lightning_ownership_body(method, &public_key, &nonce)?;
    profile.method_verifications.push(attach_well_known_proof(
        method,
        &public_key,
        ProofType::LightningAddressChallenge,
        &url,
        &nonce,
        &body,
        now,
        Some(expiry),
    )?);
    let signed = sign_profile(profile, &identity.secret_key)?;
    std::fs::write(output.join("profile.json"), serde_json::to_vec(&signed)?)?;
    std::fs::write(output.join("proof.txt"), body)?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires a public testnet Lightning Address and its signed HTTPS profile"]
async fn public_lightning_profile_and_invoice() -> Result<()> {
    let alias = std::env::var("SATSPATH_LIVE_LIGHTNING_ALIAS")?;
    let address = std::env::var("SATSPATH_LIVE_LIGHTNING_ADDRESS")?;
    let expected_key = std::env::var("SATSPATH_LIVE_LIGHTNING_RECEIVER_KEY")?;
    let network =
        std::env::var("SATSPATH_LIVE_LIGHTNING_NETWORK").unwrap_or_else(|_| "signet".into());
    ensure!(
        matches!(network.as_str(), "signet" | "testnet"),
        "public Lightning acceptance requires Signet or Testnet"
    );
    let name = satspath_core::bip353::parse_bip353_name(&alias)?;
    let canonical = canonical_identifier(&format!("{}@{}", name.user, name.domain));
    let expected_key = expected_key.parse::<secp256k1::PublicKey>()?;

    let profile = HttpResolver::new()
        .resolve_alias(&canonical)
        .await
        .context("public HTTPS profile discovery failed")?;
    ensure!(
        canonical_identifier(&profile.profile.alias) == canonical,
        "signed profile does not match the requested alias"
    );
    let method = profile
        .profile
        .methods
        .iter()
        .find(|method| matches!(method, PaymentMethod::Lightning {
            lightning_address: Some(actual_address), receiver_pubkey: Some(actual_key),
            lnurl: None, bolt12: None, ..
        } if actual_address == &address && actual_key.parse::<secp256k1::PublicKey>().ok() == Some(expected_key)))
        .context("signed profile has no Lightning method with the configured address and receiver key")?;
    ensure!(
        verified_method_descriptors(&profile)
            .await
            .contains(&method.ownership_descriptor()),
        "public Lightning method ownership is absent, expired, or invalid"
    );
    fetch_verified_method_invoice(method, 2_500, &network)
        .await
        .with_context(|| format!("{network} LNURL invoice retrieval or validation failed"))?;
    Ok(())
}
