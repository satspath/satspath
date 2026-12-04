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
