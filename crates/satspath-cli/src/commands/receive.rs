use std::time::Duration;

use anyhow::{ensure, Context, Result};
use satspath_core::{
    bip321::{parse_bip321, Bip321Instruction},
    validation::validate_amount_sats,
};
use satspath_router::{handoff::fmt_btc, payment_request::PaymentRequest};
use serde::{Deserialize, Serialize};

use super::qr::print_qr;

#[derive(Deserialize, Serialize)]
struct ReceiveHandoff {
    rail: String,
    payload: String,
}

#[derive(Deserialize, Serialize)]
struct ReceiveRequestLink {
    link: String,
}

pub async fn cmd_receive(
    amount_sats: u64,
    rail: Option<&str>,
    port: u16,
    json: bool,
    request: bool,
) -> Result<()> {
    validate_amount_sats(amount_sats)?;
    let daemon = format!("http://127.0.0.1:{port}");
    let (path, body) = if request {
        (
            "payment-request",
            serde_json::json!({ "amount_sats": amount_sats }),
        )
    } else {
        (
            "receive",
            serde_json::json!({ "amount_sats": amount_sats, "rail": rail }),
        )
    };
    let response = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()?
        .post(format!("{daemon}/v1/{path}"))
        .json(&body)
        .send()
        .await
        .with_context(|| format!("could not request a receive code from satspathd at {daemon}"))?;

    let status = response.status();
    if !status.is_success() {
        let error = response.json::<serde_json::Value>().await.ok();
        let reason = error
            .as_ref()
            .and_then(|body| body["error"].as_str())
            .unwrap_or("check your daemon profile and receive rail");
        anyhow::bail!(
            "satspathd rejected the receive request ({status}): {}",
            reason.escape_debug()
        );
    }

    if request {
        let share: ReceiveRequestLink = response.json().await.context("invalid daemon response")?;
        ensure!(
            share.link.bytes().all(|byte| byte.is_ascii_graphic()),
            "daemon returned a malformed request link"
        );
        let decoded = PaymentRequest::from_link(&share.link)?;
        ensure!(
            decoded.amount_sats == amount_sats,
            "daemon returned a link without the requested amount"
        );
        if json {
            println!("{}", serde_json::to_string_pretty(&share)?);
        } else {
            println!("Request {amount_sats} sats from SatsPath");
            println!("{}", share.link);
            print_qr(&share.link)?;
        }
        return Ok(());
    }
    let handoff: ReceiveHandoff = response.json().await.context("invalid daemon response")?;
    ensure!(
        handoff.payload.bytes().all(|byte| byte.is_ascii_graphic()),
        "daemon returned a malformed payment URI"
    );
    let uri = parse_bip321(&handoff.payload)?;
    ensure!(
        uri.amount_btc.as_deref() == Some(&fmt_btc(amount_sats)),
        "daemon returned a payment URI without the requested amount"
    );
    ensure!(
        uri.instructions.iter().any(|instruction| matches!(
            instruction,
            Bip321Instruction::Onchain { .. }
                | Bip321Instruction::SilentPayment { .. }
                | Bip321Instruction::ArkAddress { .. }
        )),
        "daemon returned a payment URI without a supported receive destination"
    );

    if json {
        println!("{}", serde_json::to_string_pretty(&handoff)?);
    } else {
        println!("Receive {amount_sats} sats");
        println!("{}", handoff.payload);
        print_qr(&handoff.payload)?;
    }
    Ok(())
}
