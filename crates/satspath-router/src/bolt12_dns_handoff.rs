//! Amount-bound invoices from DNSSEC-authenticated BOLT12 offers.

use crate::bolt12::fetch_bolt12_invoice;
use anyhow::{ensure, Context, Result};
use bitcoin::Network;
pub use satspath_core::sdk_bolt12::{prepare_bolt12_dns_handoff_at, Bolt12DnsHandoff};
use satspath_core::{
    bip353::parse_bip353_name,
    sdk_bolt12::{checked_offer, test_chain},
};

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
    use satspath_core::Bip353Resolution;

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
