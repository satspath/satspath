use std::{io::Read, path::Path};

use anyhow::{bail, ensure, Context, Result};
use satspath_router::{
    direct_fees::{select_lowest_direct_fee, DirectFeeQuote, DirectFeeRequest},
    PaymentRail, PaymentUrgency, QuoteResponse, SenderCapabilities,
};
use serde::Deserialize;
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
) -> Result<()> {
    const MAX_BOOK_BYTES: u64 = 512 * 1024;
    satspath_core::privacy::validate_ascii_identifier(recipient)?;
    ensure!(!recipient.trim().is_empty(), "recipient must not be empty");
    ensure!(
        matches!(
            network,
            "bitcoin" | "mainnet" | "testnet" | "signet" | "regtest" | "mutinynet"
        ),
        "unsupported comparison network"
    );
    let mut bytes = Vec::new();
    std::fs::File::open(input)?
        .take(MAX_BOOK_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_BOOK_BYTES,
        "fee book exceeds 512 KiB"
    );
    let book: FeeBook = serde_json::from_slice(&bytes).context("invalid sender fee book")?;
    let sender = SenderCapabilities {
        has_onchain: book.sender.onchain,
        has_lightning: book.sender.lightning,
        ark_server: book.sender.ark_server.clone(),
    };
    let sender_ark_operator = book
        .sender
        .ark_operator
        .as_deref()
        .map(str::parse)
        .transpose()
        .context("invalid x-only sender Ark operator key")?;
    ensure!(
        sender.ark_server.is_some() == sender_ark_operator.is_some(),
        "sender Ark capability requires both its ASP origin and operator key"
    );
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
        serde_json::to_string(&compare(&request, &book.candidates)?)?
    );
    Ok(())
}

fn compare(request: &DirectFeeRequest<'_>, candidates: &[Candidate]) -> Result<Value> {
    let quotes: Vec<_> = candidates
        .iter()
        .map(|candidate| DirectFeeQuote {
            handoff: &candidate.handoff,
            network: &candidate.network,
            amount_sats: candidate.amount_sats,
            urgency: candidate.urgency,
            available: candidate.available,
            total_fee_msats: candidate.total_fee_msats,
            fee_source: &candidate.fee_source,
            quoted_at: candidate.quoted_at,
            expires_at: candidate.expires_at,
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
        let selection = compare(&request, &estimates).unwrap();
        assert_eq!(selection["status"], "fee_selection");
        assert_eq!(selection["total_fee_msats"], 8);
        assert_eq!(selection["fee_source"], "ready");
        assert_eq!(selection["requires_host_wallet_approval"], true);
        request.max_fee_msats = 7;
        assert_eq!(compare(&request, &estimates).unwrap()["status"], "no_route");

        template["total_fee_msats"] = json!(0);
        let zero = [serde_json::from_value(template).unwrap()];
        assert_eq!(compare(&request, &zero).unwrap()["total_fee_msats"], 0);
    }
}
