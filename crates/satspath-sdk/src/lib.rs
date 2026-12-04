//! Native SatsPath public payment resolution and handoff APIs.

pub use satspath_core::{Bip353Resolution, BitcoinNetwork, PaymentMethod, SatsPathError};
pub use satspath_router::{
    direct_fees::{select_lowest_direct_fee, DirectFeeQuote, DirectFeeRequest, DirectFeeSelection},
    handoff::validate_payload,
    PaymentRail, PaymentUrgency, QuoteRecipient, QuoteResponse, SenderCapabilities,
};

pub use satspath_core::bip353::resolve_bip353;
pub use satspath_router::bolt12_dns_handoff;

pub mod sdk_handoff {
    pub use satspath_core::sdk_handoff::*;
    pub use satspath_router::sdk_ark::{
        prepare_ark_dns_handoff_at, resolve_ark_dns_handoff, ArkNetwork,
    };
    pub use satspath_router::sdk_lightning::{
        prepare_lightning_handoff, resolve_lightning_handoff,
    };
}
