use std::{io::Read, path::Path};

use anyhow::{bail, ensure, Context, Result};
use satspath_router::{
    alias_handoffs::{
        resolve_dns_handoffs, resolve_profile_handoffs, AliasHandoffRequest, ResolvedHandoffs,
    },
    direct_fees::{select_lowest_direct_fee, DirectFeeQuote, DirectFeeRequest},
    PaymentRail, PaymentUrgency, QuoteResponse, SenderCapabilities,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};

#[derive(Deserialize)]
struct FeeBook {
    sender: Sender,
    candidates: Vec<Candidate>,
}

#[derive(Deserialize)]
struct Sender {
    #[serde(default)]
    onchain: bool,
    #[serde(default)]
    lightning: bool,
    ark_server: Option<String>,
    ark_operator: Option<String>,
}

#[derive(Deserialize)]
struct Candidate {
    handoff: QuoteResponse,
    network: String,
    amount_sats: u64,
    urgency: PaymentUrgency,
    available: bool,
    total_fee_msats: Option<u64>,
    fee_source: String,
    quoted_at: u64,
    expires_at: u64,
}

impl Sender {
    fn capabilities(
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

fn read_book<T: DeserializeOwned>(input: &Path) -> Result<T> {
    const MAX_BOOK_BYTES: u64 = 512 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(input)?
        .take(MAX_BOOK_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_BOOK_BYTES,
        "fee input exceeds 512 KiB"
    );
    serde_json::from_slice(&bytes)
        .with_context(|| format!("invalid JSON input {}", input.display()))
}

/// Resolve payable candidates so the payer can estimate fees for their exact payloads.
pub async fn cmd_resolve_direct_handoffs(
    sender_file: &Path,
    recipient: &str,
    amount_sats: u64,
    network: &str,
    identity_pin: Option<&str>,
) -> Result<()> {
    let sender: Sender = read_book(sender_file)?;
    let (sender, operator) = sender.capabilities()?;
    let request = AliasHandoffRequest {
        recipient,
        amount_sats,
        network,
        sender: &sender,
        sender_ark_operator: operator,
    };
    let resolved = match identity_pin {
        Some(pin) => {
            let resolver = super::get_resolver(recipient)?;
            resolve_profile_handoffs(&resolver, &request, pin).await?
        }
        None => resolve_dns_handoffs(&request).await?,
    };
    println!("{}", serde_json::to_string(&resolved)?);
    Ok(())
}

pub fn parse_fee_urgency(value: &str) -> Result<PaymentUrgency, String> {
    match value {
        "urgent" => Ok(PaymentUrgency::Urgent),
        "commercial" => Ok(PaymentUrgency::Commercial),
        "normal" => Ok(PaymentUrgency::Normal),
        "economy" => Ok(PaymentUrgency::Economy),
        _ => Err("expected urgent, commercial, normal or economy".into()),
    }
}

/// Compare handoffs supplied by a trusted resolver and estimates from the payer.
pub fn cmd_compare_direct_fees(
    input: &Path,
    recipient: &str,
    amount_sats: u64,
    network: &str,
    urgency: PaymentUrgency,
    max_fee_msats: u64,
    resolved_input: Option<&Path>,
) -> Result<()> {
    satspath_core::privacy::validate_ascii_identifier(recipient)?;
    ensure!(!recipient.trim().is_empty(), "recipient must not be empty");
    ensure!(
        matches!(
            network,
            "bitcoin" | "mainnet" | "testnet" | "signet" | "regtest" | "mutinynet"
        ),
        "unsupported comparison network"
    );
    let book: FeeBook = read_book(input)?;
    let resolved: Option<ResolvedHandoffs> = resolved_input.map(read_book).transpose()?;
    let (sender, sender_ark_operator) = book.sender.capabilities()?;
    let request = DirectFeeRequest {
        recipient,
        amount_sats,
        network,
        urgency,
        max_fee_msats,
        sender: &sender,
        sender_ark_operator,
        now: chrono::Utc::now().timestamp().max(0) as u64,
    };
    println!(
        "{}",
        serde_json::to_string(&compare_with_alias(
            &request,
            &book.candidates,
            resolved.as_ref()
        )?)?
    );
    Ok(())
}

fn compare_with_alias(
    request: &DirectFeeRequest<'_>,
    candidates: &[Candidate],
    resolved: Option<&ResolvedHandoffs>,
) -> Result<Value> {
    if let Some(bundle) = resolved {
        ensure!(
            satspath_core::privacy::canonical_identifier(&bundle.recipient)
                == satspath_core::privacy::canonical_identifier(request.recipient)
                && bundle.amount_sats == request.amount_sats
                && bundle.network == request.network,
            "resolved handoffs do not match the requested recipient, amount, and network"
        );
    }
    let quotes: Vec<_> = candidates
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
        .collect();
    let Some(selection) = select_lowest_direct_fee(request, &quotes)? else {
        return Ok(
            json!({"status":"no_route", "reason":"no available, comparable direct handoff within the fee cap"}),
        );
    };
    let QuoteResponse::Ok { qr, .. } = selection.quote.handoff else {
        bail!("selected handoff cannot be reviewed");
    };
    let rail = match selection.rail {
        PaymentRail::Onchain => "onchain",
        PaymentRail::Lightning => "lightning",
        PaymentRail::Ark => "ark",
    };
    Ok(json!({
        "status": "fee_selection",
        "rail": rail,
        "recipient": request.recipient,
        "amount_sats": request.amount_sats,
        "network": request.network,
        "total_fee_msats": selection.total_fee_msats,
        "fee_source": selection.quote.fee_source,
        "fee_expires_at": selection.quote.expires_at,
        "payment_payload": qr,
        "requires_host_wallet_approval": true,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fee_output_excludes_unknown_expired_or_unavailable_estimates() {
        let address = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
        let mut template = json!({
            "handoff": {
                "status": "ok",
                "recipient": {
                    "alias": "alice@example.com", "verified": true,
                    "profile_signature_verified": true, "identifier_verified": true,
                    "identifier_verification": "fixture"
                },
                "selected_method": {
                    "type": "Onchain", "label": "Bitcoin", "network": "Mainnet",
                    "address": address, "address_list": []
                },
                "reason": "fixture",
                "qr": format!("bitcoin:{address}?amount=0.00001000")
            },
            "network": "bitcoin", "amount_sats": 1000, "urgency": "Normal",
            "available": true, "total_fee_msats": 8, "fee_source": "ready",
            "quoted_at": 90, "expires_at": 110
        });
        let mut estimates = vec![serde_json::from_value(template.clone()).unwrap()];
        for (field, value) in [
            ("available", json!(false)),
            ("expires_at", json!(100)),
            ("total_fee_msats", Value::Null),
        ] {
            let mut cheaper = template.clone();
            cheaper["total_fee_msats"] = json!(0);
            cheaper[field] = value;
            estimates.push(serde_json::from_value(cheaper).unwrap());
        }
        let sender = SenderCapabilities {
            has_onchain: true,
            ..Default::default()
        };
        let mut request = DirectFeeRequest {
            recipient: "alice@example.com",
            network: "bitcoin",
            amount_sats: 1000,
            urgency: PaymentUrgency::Normal,
            now: 100,
            max_fee_msats: 8,
            sender: &sender,
            sender_ark_operator: None,
        };
        let selection = compare_with_alias(&request, &estimates, None).unwrap();
        assert_eq!(selection["status"], "fee_selection");
        assert_eq!(selection["total_fee_msats"], 8);
        assert_eq!(selection["fee_source"], "ready");
        assert_eq!(selection["requires_host_wallet_approval"], true);
        let mut bundle = ResolvedHandoffs {
            recipient: request.recipient.into(),
            amount_sats: request.amount_sats,
            network: request.network.into(),
            candidates: vec![satspath_router::alias_handoffs::ResolvedHandoff {
                handoff: estimates[0].handoff.clone(),
                expires_at: Some(105),
            }],
            rejected: Vec::new(),
        };
        let resolved = compare_with_alias(&request, &estimates, Some(&bundle)).unwrap();
        assert_eq!(resolved["fee_expires_at"], 105);
        bundle.candidates[0].expires_at = Some(request.now);
        assert_eq!(
            compare_with_alias(&request, &estimates, Some(&bundle)).unwrap()["status"],
            "no_route"
        );
        bundle.candidates.clear();
        assert_eq!(
            compare_with_alias(&request, &estimates, Some(&bundle)).unwrap()["status"],
            "no_route"
        );
        request.max_fee_msats = 7;
        assert_eq!(
            compare_with_alias(&request, &estimates, None).unwrap()["status"],
            "no_route"
        );

        template["total_fee_msats"] = json!(0);
        let zero = [serde_json::from_value(template).unwrap()];
        assert_eq!(
            compare_with_alias(&request, &zero, None).unwrap()["total_fee_msats"],
            0
        );
    }
}
