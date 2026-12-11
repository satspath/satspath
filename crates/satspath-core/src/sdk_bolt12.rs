//! Shared wallet delivery for DNSSEC-authenticated BOLT12 invoices.

use crate::{
    bip321::{parse_bip321, Bip321Instruction},
    bolt12::{parse_bolt12_offer, validate_standard_bolt12_handoff_at, Bolt12Invoice, Bolt12Offer},
    sdk_handoff::{HandoffProof, HandoffRail, PreparedHandoff},
    Bip353Resolution, BitcoinNetwork,
};
use anyhow::{ensure, Context, Result};
use bitcoin::Network;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Bolt12DnsHandoff {
    pub alias: String,
    pub dns_name: String,
    pub network: Network,
    pub amount_sats: u64,
    pub offer: String,
    pub invoice: String,
    pub expires_at: u64,
}

pub fn test_chain(network: Network) -> Result<BitcoinNetwork> {
    match network {
        Network::Regtest => Ok(BitcoinNetwork::Regtest),
        Network::Signet => Ok(BitcoinNetwork::Signet),
        Network::Testnet => Ok(BitcoinNetwork::Testnet),
        _ => anyhow::bail!("BOLT12 DNS handoffs require a supported test network"),
    }
}

pub fn checked_offer(
    resolution: &Bip353Resolution,
    amount_sats: u64,
    network: Network,
    now: i64,
) -> Result<Bolt12Offer> {
    test_chain(network)?;
    resolution.require_fresh_dnssec_at(now)?;
    crate::validation::validate_amount_sats(amount_sats)?;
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

impl Bolt12DnsHandoff {
    /// Convert the verified invoice to the portable wallet handoff shape.
    pub fn into_prepared(self) -> Result<PreparedHandoff> {
        Ok(PreparedHandoff {
            alias: self.alias,
            amount_sats: self.amount_sats,
            network: self.network,
            rail: HandoffRail::Bolt12,
            payment_uri: self.invoice,
            proof: HandoffProof::Dnssec {
                dns_name: self.dns_name,
                expires_at: i64::try_from(self.expires_at)
                    .context("invalid BOLT12 handoff expiry")?,
            },
        })
    }
}
