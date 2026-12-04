#![cfg(feature = "std")]

use anyhow::{ensure, Context, Result};
use satspath_core::{privacy::canonical_identifier, HttpResolver, PaymentMethod, ProfileResolver};
use satspath_router::lightning::{fetch_verified_method_invoice, verified_method_descriptors};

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
    let canonical = format!("{}@{}", name.user, name.domain);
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
