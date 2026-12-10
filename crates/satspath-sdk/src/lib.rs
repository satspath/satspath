//! Native SatsPath public payment resolution and handoff APIs.

pub use satspath_core::{Bip353Resolution, BitcoinNetwork, PaymentMethod, SatsPathError};
pub use satspath_router::{
    direct_fees::{select_lowest_direct_fee, DirectFeeQuote, DirectFeeRequest, DirectFeeSelection},
    handoff::validate_payload,
    PaymentRail, PaymentUrgency, QuoteRecipient, QuoteResponse, SenderCapabilities,
};

pub use satspath_core::bip353::resolve_bip353;
pub use satspath_router::alias_handoffs;
pub use satspath_router::bolt12_dns_handoff;

pub mod sdk_handoff {
    pub use satspath_core::sdk_handoff::*;
    pub use satspath_router::sdk_ark::{
        prepare_ark_dns_handoff_at, resolve_ark_dns_handoff, ArkNetwork,
    };
    pub use satspath_router::sdk_lightning::{
        prepare_lightning_handoff, resolve_lightning_handoff,
    };

    /// Prepare the standard test-network BOLT12 invoice in the shared SDK format.
    pub async fn resolve_bolt12_dns_handoff(
        request: &HandoffRequest,
    ) -> Result<PreparedHandoff, HandoffError> {
        use satspath_core::SatsPathError;
        if request.rail != HandoffRail::Bolt12 {
            return Err(HandoffError::UnsupportedRail(request.rail));
        }
        let handoff = satspath_router::bolt12_dns_handoff::resolve_bolt12_dns_handoff(
            &request.alias,
            request.amount_sats,
            request.network,
        )
        .await
        .map_err(|error| HandoffError::Rejected(SatsPathError::Bip353(error.to_string())))?;
        let expires_at = i64::try_from(handoff.expires_at).map_err(|_| {
            HandoffError::Rejected(SatsPathError::Bip353(
                "invalid BOLT12 handoff expiry".into(),
            ))
        })?;
        Ok(PreparedHandoff {
            alias: handoff.alias,
            network: handoff.network,
            amount_sats: handoff.amount_sats,
            rail: HandoffRail::Bolt12,
            payment_uri: handoff.invoice,
            proof: HandoffProof::Dnssec {
                dns_name: handoff.dns_name,
                expires_at,
            },
        })
    }
}
