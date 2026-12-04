//! Typed SDK handoffs for DNSSEC-authenticated Ark instructions.

use bitcoin::secp256k1::PublicKey;
use satspath_core::{
    bip353::parse_bip353_name,
    sdk_handoff::{HandoffError, HandoffProof, HandoffRail, HandoffRequest, PreparedHandoff},
    Bip353Resolution, SatsPathError,
};

pub use crate::ark::ArkNetwork;
use crate::{
    ark::{ArkAspDiscovery, LiveArkAspClient},
    ark_receive::ark_handoff_from_bip353_at,
};

fn validate_request(request: &HandoffRequest<ArkNetwork>) -> Result<(), HandoffError> {
    if request.rail != HandoffRail::Ark {
        return Err(HandoffError::UnsupportedRail(request.rail));
    }
    if request.network == ArkNetwork::Bitcoin {
        return Err(HandoffError::InvalidRequest(
            SatsPathError::InvalidPaymentPointer(
                "Ark DNS handoffs require a supported test network".into(),
            ),
        ));
    }
    satspath_core::validation::validate_amount_sats(request.amount_sats)
        .map_err(HandoffError::InvalidRequest)
}

/// Resolve the name with strict DNSSEC and discover the independently pinned ASP.
pub async fn resolve_ark_dns_handoff(
    request: &HandoffRequest<ArkNetwork>,
    asp_origin: &str,
    operator_pin: PublicKey,
) -> Result<PreparedHandoff<ArkNetwork>, HandoffError> {
    validate_request(request)?;
    let resolution = satspath_core::bip353::resolve_bip353(&request.alias)
        .await
        .map_err(HandoffError::Resolution)?;
    let discovery = LiveArkAspClient::new(asp_origin, request.network)
        .get_asp_discovery()
        .await
        .map_err(|error| {
            HandoffError::Resolution(SatsPathError::NetworkError(error.to_string()))
        })?;
    prepare_ark_dns_handoff_at(
        request,
        &resolution,
        &discovery,
        operator_pin,
        chrono::Utc::now().timestamp(),
    )
}

/// Bind authenticated DNS and live ASP discovery to the selected amount and network.
pub fn prepare_ark_dns_handoff_at(
    request: &HandoffRequest<ArkNetwork>,
    resolution: &Bip353Resolution,
    discovery: &ArkAspDiscovery,
    operator_pin: PublicKey,
    now: i64,
) -> Result<PreparedHandoff<ArkNetwork>, HandoffError> {
    validate_request(request)?;
    let name = parse_bip353_name(&request.alias).map_err(HandoffError::InvalidRequest)?;
    let rejected = |reason: String| HandoffError::Rejected(SatsPathError::Bip353(reason));
    if !name
        .dns_name
        .eq_ignore_ascii_case(&resolution.name.dns_name)
    {
        return Err(rejected(
            "DNS resolution does not match the requested alias".into(),
        ));
    }
    let payment_uri = ark_handoff_from_bip353_at(
        resolution,
        request.amount_sats,
        request.network,
        operator_pin,
        discovery,
        now,
    )
    .map_err(|error| rejected(error.to_string()))?;
    let expires_at = resolution
        .expires_at()
        .ok_or_else(|| rejected("DNS expiry unavailable".into()))?;
    Ok(PreparedHandoff {
        alias: name.display,
        amount_sats: request.amount_sats,
        network: request.network,
        rail: HandoffRail::Ark,
        payment_uri,
        proof: HandoffProof::Dnssec {
            dns_name: name.dns_name,
            expires_at,
        },
    })
}
