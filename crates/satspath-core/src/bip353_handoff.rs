//! Shared typed output for native and browser DNSSEC payment handoffs.

use bitcoin::Network;
use serde::{Deserialize, Serialize};

use crate::{bip353::parse_bip353_name, Bip353Resolution, SatsPathError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Bip353HandoffRail {
    Onchain,
    SilentPayment,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bip353HandoffRequest {
    pub alias: String,
    pub amount_sats: u64,
    pub network: Network,
    pub rail: Bip353HandoffRail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bip353Handoff {
    pub alias: String,
    pub amount_sats: u64,
    pub network: Network,
    pub rail: Bip353HandoffRail,
    pub payment_uri: String,
    pub proof: Bip353HandoffProof,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum Bip353HandoffProof {
    Dnssec { dns_name: String, expires_at: i64 },
}

#[derive(Debug, thiserror::Error)]
pub enum Bip353HandoffError {
    #[error("DNS handoff request failed: {0}")]
    InvalidRequest(#[source] SatsPathError),
    #[error("DNSSEC resolution failed: {0}")]
    Resolution(#[source] SatsPathError),
    #[error("DNS handoff rejected: {0}")]
    Rejected(#[source] SatsPathError),
}

/// Bind a trusted DNSSEC resolution to the request and comparison time.
pub fn prepare_bip353_handoff_at(
    request: &Bip353HandoffRequest,
    resolution: &Bip353Resolution,
    now: i64,
) -> Result<Bip353Handoff, Bip353HandoffError> {
    let name = parse_bip353_name(&request.alias).map_err(Bip353HandoffError::InvalidRequest)?;
    if !name
        .dns_name
        .eq_ignore_ascii_case(&resolution.name.dns_name)
    {
        return Err(Bip353HandoffError::Rejected(SatsPathError::Bip353(
            "DNS resolution does not match the requested alias".into(),
        )));
    }
    let amount = satspath_handoff::format_btc_amount(request.amount_sats);
    let payment_uri = match request.rail {
        Bip353HandoffRail::Onchain => {
            let address = resolution
                .onchain_address_at(request.amount_sats, request.network, now)
                .map_err(Bip353HandoffError::Rejected)?;
            format!("bitcoin:{address}?amount={amount}")
        }
        Bip353HandoffRail::SilentPayment => {
            let address = resolution
                .silent_payment_address_at(request.amount_sats, request.network, now)
                .map_err(Bip353HandoffError::Rejected)?;
            format!("bitcoin:?sp={address}&amount={amount}")
        }
    };
    let expires_at = resolution.expires_at().ok_or_else(|| {
        Bip353HandoffError::Rejected(SatsPathError::Bip353("DNS expiry unavailable".into()))
    })?;
    Ok(Bip353Handoff {
        alias: name.display,
        amount_sats: request.amount_sats,
        network: request.network,
        rail: request.rail,
        payment_uri,
        proof: Bip353HandoffProof::Dnssec {
            dns_name: name.dns_name,
            expires_at,
        },
    })
}

/// Resolve the requested public name, then prepare a typed handoff.
#[cfg(feature = "std")]
pub async fn resolve_bip353_handoff(
    request: &Bip353HandoffRequest,
) -> Result<Bip353Handoff, Bip353HandoffError> {
    crate::validation::validate_amount_sats(request.amount_sats)
        .map_err(Bip353HandoffError::InvalidRequest)?;
    let resolution = crate::bip353::resolve_bip353(&request.alias)
        .await
        .map_err(Bip353HandoffError::Resolution)?;
    prepare_bip353_handoff_at(request, &resolution, chrono::Utc::now().timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_dns_handoff_binds_alias_amount_network_and_proof_expiry() {
        let mut request = Bip353HandoffRequest {
            alias: "alice@example.com".into(),
            amount_sats: 21_000,
            network: Network::Bitcoin,
            rail: Bip353HandoffRail::Onchain,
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
}
