//! Typed SDK handoffs for DNSSEC-authenticated Ark instructions.

use bitcoin::secp256k1::PublicKey;
use satspath_core::{
    sdk_handoff::{HandoffError, HandoffRequest, PreparedHandoff},
    SatsPathError,
};

use crate::ark::LiveArkAspClient;
use satspath_core::sdk_ark::validate_request;
pub use satspath_core::sdk_ark::{prepare_ark_dns_handoff_at, ArkNetwork};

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
