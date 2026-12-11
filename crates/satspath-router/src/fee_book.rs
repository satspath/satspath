//! The payer-side fee estimate format shared by the CLI and dashboard.

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};

use crate::{
    alias_handoffs::ResolvedHandoffs,
    direct_fees::{DirectFeeQuote, DirectFeeRequest},
    PaymentUrgency, QuoteResponse, SenderCapabilities,
};

#[derive(Debug, Serialize, Deserialize)]
pub struct FeeBook {
    pub sender: FeeSender,
    pub candidates: Vec<FeeEstimate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeeSender {
    #[serde(default)]
    pub onchain: bool,
    #[serde(default)]
    pub lightning: bool,
    pub ark_server: Option<String>,
    pub ark_operator: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FeeEstimate {
    pub handoff: QuoteResponse,
    pub network: String,
    pub amount_sats: u64,
    pub urgency: PaymentUrgency,
    pub available: bool,
    pub total_fee_msats: Option<u64>,
    pub fee_source: String,
    pub quoted_at: u64,
    pub expires_at: u64,
}

impl FeeSender {
    pub fn capabilities(
        &self,
    ) -> Result<(
        SenderCapabilities,
        Option<bitcoin::secp256k1::XOnlyPublicKey>,
    )> {
        let operator = self
            .ark_operator
            .as_deref()
            .map(str::parse)
            .transpose()
            .context("invalid x-only sender Ark operator key")?;
        ensure!(
            self.ark_server.is_some() == operator.is_some(),
            "sender Ark capability requires both its ASP origin and operator key"
        );
        Ok((
            SenderCapabilities {
                has_onchain: self.onchain,
                has_lightning: self.lightning,
                ark_server: self.ark_server.clone(),
            },
            operator,
        ))
    }
}

/// Bind imported estimates to the exact instructions from the trusted resolver.
pub fn bind_fee_estimates<'a>(
    request: &DirectFeeRequest<'_>,
    candidates: &'a [FeeEstimate],
    resolved: Option<&'a ResolvedHandoffs>,
) -> Result<Vec<DirectFeeQuote<'a>>> {
    if let Some(bundle) = resolved {
        ensure!(
            satspath_core::privacy::canonical_identifier(&bundle.recipient)
                == satspath_core::privacy::canonical_identifier(request.recipient)
                && bundle.amount_sats == request.amount_sats
                && bundle.network == request.network,
            "resolved handoffs do not match the requested recipient, amount, and network"
        );
    }
    Ok(candidates
        .iter()
        .filter_map(|candidate| {
            let (handoff, expires_at) = if let Some(bundle) = resolved {
                let QuoteResponse::Ok { qr, .. } = &candidate.handoff else { return None; };
                let source = bundle.candidates.iter().find(|source| {
                    matches!(&source.handoff, QuoteResponse::Ok { qr: payload, .. } if payload == qr)
                })?;
                (&source.handoff, candidate.expires_at.min(source.expires_at.unwrap_or(u64::MAX)))
            } else {
                (&candidate.handoff, candidate.expires_at)
            };
            Some(DirectFeeQuote {
            handoff,
            network: &candidate.network,
            amount_sats: candidate.amount_sats,
            urgency: candidate.urgency,
            available: candidate.available,
            total_fee_msats: candidate.total_fee_msats,
            fee_source: &candidate.fee_source,
            quoted_at: candidate.quoted_at,
            expires_at,
            })
        })
        .collect())
}
