//! Amount-bound invoices from DNSSEC-authenticated BOLT12 offers.

use anyhow::{ensure, Context, Result};
use bitcoin::Network;
use satspath_core::{
    bip321::{parse_bip321, Bip321Instruction},
    bip353::parse_bip353_name,
    bolt12::validate_standard_bolt12_handoff_at,
    Bip353Resolution, BitcoinNetwork,
};
use serde::Serialize;

use crate::bolt12::{fetch_bolt12_invoice, parse_bolt12_offer, Bolt12Invoice, Bolt12Offer};

#[derive(Debug, Serialize)]
pub struct Bolt12DnsHandoff {
    pub alias: String,
    pub dns_name: String,
    pub network: Network,
    pub amount_sats: u64,
    pub offer: String,
    pub invoice: String,
    pub expires_at: u64,
}

fn test_chain(network: Network) -> Result<BitcoinNetwork> {
    match network {
        Network::Regtest => Ok(BitcoinNetwork::Regtest),
        Network::Signet => Ok(BitcoinNetwork::Signet),
        Network::Testnet => Ok(BitcoinNetwork::Testnet),
        _ => anyhow::bail!("BOLT12 DNS handoffs require a supported test network"),
    }
}

fn checked_offer(
    resolution: &Bip353Resolution,
    amount_sats: u64,
    network: Network,
    now: i64,
) -> Result<Bolt12Offer> {
    test_chain(network)?;
    resolution.require_fresh_dnssec_at(now)?;
    satspath_core::validation::validate_amount_sats(amount_sats)?;
    let parsed = parse_bip321(&resolution.bitcoin_uri)?;
    if let Some(published_amount) = parsed.amount_btc {
        ensure!(
            satspath_handoff::btc_amount(&published_amount).map_err(anyhow::Error::msg)?
                == amount_sats,
            "published amount does not match requested BOLT12 amount"
        );
    }
    ensure!(
        !parsed.instructions.iter().any(|instruction| matches!(
            instruction,
            Bip321Instruction::Unknown { required: true, .. }
        )),
        "BIP-353 record contains an unsupported required instruction"
    );
    let mut offers = parsed
        .instructions
        .iter()
        .filter_map(|instruction| match instruction {
            Bip321Instruction::Bolt12Offer { offer } => Some(offer),
            _ => None,
        });
    let offer = offers
        .next()
        .filter(|_| offers.next().is_none())
        .context("BIP-353 record must contain one BOLT12 offer")?;
    satspath_handoff::bolt12(offer, Some(network), now.max(0) as u64)
        .map_err(anyhow::Error::msg)?;
    let offer = parse_bolt12_offer(offer)?;
    ensure!(
        offer.is_amount_valid(amount_sats * 1_000),
        "amount violates the BOLT12 offer"
    );
    Ok(offer)
}

/// Bind an invoice returned by the configured gateway to the exact DNS offer.
pub fn prepare_bolt12_dns_handoff_at(
    resolution: &Bip353Resolution,
    invoice: &Bolt12Invoice,
    amount_sats: u64,
    network: Network,
    now: i64,
) -> Result<Bolt12DnsHandoff> {
    let offer = checked_offer(resolution, amount_sats, network, now)?;
    validate_standard_bolt12_handoff_at(
        invoice,
        &offer,
        amount_sats * 1_000,
        test_chain(network)?,
        now.max(0) as u64,
    )?;
    let dns_expiry = resolution
        .ttl_seconds
        .and_then(|ttl| resolution.resolved_at.checked_add(i64::from(ttl)))
        .and_then(|expiry| u64::try_from(expiry).ok())
        .context("DNS expiry unavailable")?;
    let expires_at = [
        Some(dns_expiry),
        offer.absolute_expiry,
        invoice.absolute_expiry,
        invoice
            .relative_expiry
            .map(|seconds| invoice.created_at.saturating_add(seconds)),
    ]
    .into_iter()
    .flatten()
    .min()
    .context("handoff expiry unavailable")?;
    Ok(Bolt12DnsHandoff {
        alias: resolution.name.display.clone(),
        dns_name: resolution.name.dns_name.clone(),
        network,
        amount_sats,
        offer: offer.offer,
        invoice: invoice.invoice.clone(),
        expires_at,
    })
}

/// Resolve a DNSSEC alias and request its invoice from the configured HTTPS gateway.
pub async fn resolve_bolt12_dns_handoff(
    alias: &str,
    amount_sats: u64,
    network: Network,
) -> Result<Bolt12DnsHandoff> {
    test_chain(network)?;
    satspath_core::validation::validate_amount_sats(amount_sats)?;
    let gateway = std::env::var("SATSPATH_BOLT12_PROXY")
        .context("configure SATSPATH_BOLT12_PROXY to request BOLT12 invoices")?;
    let url = url::Url::parse(&gateway).context("invalid BOLT12 gateway URL")?;
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "BOLT12 gateway must use HTTPS without credentials, query, or fragment"
    );
    let name = parse_bip353_name(alias)?;
    let resolution = satspath_core::bip353::resolve_bip353(alias).await?;
    ensure!(
        resolution
            .name
            .dns_name
            .eq_ignore_ascii_case(&name.dns_name),
        "BIP-353 alias mismatch"
    );
    let offer = checked_offer(
        &resolution,
        amount_sats,
        network,
        chrono::Utc::now().timestamp(),
    )?;
    let invoice = fetch_bolt12_invoice(&offer, amount_sats * 1_000, None, None, None).await?;
    prepare_bolt12_dns_handoff_at(
        &resolution,
        &invoice,
        amount_sats,
        network,
        chrono::Utc::now().timestamp(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_handoff_accepts_cln_invoice_only_for_the_exact_offer_amount_chain_and_ttl() {
        let wire: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/bolt12-cln-regtest.json"))
                .unwrap();
        let offer = wire["offer"].as_str().unwrap();
        let invoice =
            crate::bolt12::parse_bolt12_invoice(wire["invoice"].as_str().unwrap()).unwrap();
        let now = invoice.created_at as i64;
        let mut resolution = Bip353Resolution {
            name: parse_bip353_name("alice@example.com").unwrap(),
            bitcoin_uri: format!("bitcoin:?lno={offer}"),
            dnssec_validated: true,
            ttl_seconds: Some(300),
            resolved_at: now,
            warnings: Vec::new(),
        };
        let handoff =
            prepare_bolt12_dns_handoff_at(&resolution, &invoice, 2500, Network::Regtest, now)
                .unwrap();
        assert_eq!(handoff.invoice, invoice.invoice);
        assert_eq!(handoff.amount_sats, 2500);
        assert_eq!(handoff.expires_at, now as u64 + 300);
        assert!(
            prepare_bolt12_dns_handoff_at(&resolution, &invoice, 2501, Network::Regtest, now)
                .is_err()
        );
        assert!(
            prepare_bolt12_dns_handoff_at(&resolution, &invoice, 2500, Network::Signet, now)
                .is_err()
        );
        assert!(prepare_bolt12_dns_handoff_at(
            &resolution,
            &invoice,
            2500,
            Network::Regtest,
            now + 300
        )
        .is_err());
        let changed = wire["changed_offer"].as_str().unwrap();
        resolution.bitcoin_uri = format!("bitcoin:?lno={changed}");
        assert!(
            prepare_bolt12_dns_handoff_at(&resolution, &invoice, 2500, Network::Regtest, now)
                .unwrap_err()
                .to_string()
                .contains("does not commit to the requested offer")
        );
    }
}
