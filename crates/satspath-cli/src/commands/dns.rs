//! `satspath dns resolve` — BIP-353 DNS payment-instruction resolution.
//!
//! Mainnet **preview** only: resolves and displays public payment instructions.
//! It never pays, signs, or broadcasts. Strict DNSSEC is the default; the
//! `--allow-insecure-dns-for-dev` flag drops to an insecure dev mode with loud
//! warnings and must never be used on mainnet.

use anyhow::Result;
use bitcoin::Network;
use serde::Serialize;

use satspath_core::bip321::{parse_bip321, Bip321Instruction};
use satspath_core::bip353::{
    resolve_bip353, resolve_bip353_with, Bip353Resolution, DnssecPolicy, DohTxtResolver,
    HickoryDnssecTxtResolver,
};
use satspath_core::sdk_handoff::{prepare_bip353_handoff_at, HandoffRail, HandoffRequest};

/// Resolve and print a BIP-353 DNS payment instruction with local DNSSEC validation by default.
///
/// `allow_insecure` uses DoH without DNSSEC validation for development. `json`
/// selects JSON output; otherwise prints a human-readable preview. Resolution
/// failures in discovery mode are printed and return `Ok(())`. The optional
/// on-chain handoff mode requires strict DNSSEC and returns an error on failure.
pub async fn cmd_dns_resolve(
    name: &str,
    json: bool,
    allow_insecure: bool,
    dot: bool,
    onchain: Option<(u64, Network)>,
) -> Result<()> {
    if let Some((sats, _)) = onchain {
        satspath_core::validation::validate_amount_sats(sats)?;
        anyhow::ensure!(!allow_insecure, "on-chain handoffs require strict DNSSEC");
    }
    let policy = if allow_insecure {
        DnssecPolicy::DevInsecure
    } else {
        DnssecPolicy::Strict
    };

    let now = chrono::Utc::now().timestamp();
    let result = if allow_insecure {
        let resolver = DohTxtResolver::new();
        resolve_bip353_with(&resolver, name, policy, now).await
    } else {
        let resolver = if dot {
            HickoryDnssecTxtResolver::over_tls()?
        } else {
            HickoryDnssecTxtResolver::new()
        };
        resolve_bip353_with(&resolver, name, policy, now).await
    };

    if let Some((amount_sats, network)) = onchain {
        let resolution = result?;
        let report = onchain_report(
            &resolution,
            amount_sats,
            network,
            chrono::Utc::now().timestamp(),
        )?;
        if json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!("Name:   {}", report.resolution.name.display);
            println!("DNSSEC: verified");
            println!("Network: {}", report.network);
            println!("On-chain handoff: {}", report.handoff_uri);
        }
        return Ok(());
    }

    if json {
        // JSON mode prints ONLY JSON — success or a structured error object.
        match result {
            Ok(resolution) => println!("{}", serde_json::to_string_pretty(&resolution)?),
            Err(e) => {
                let err = serde_json::json!({ "status": "error", "error": e.to_string() });
                println!("{}", serde_json::to_string_pretty(&err)?);
            }
        }
        return Ok(());
    }

    if allow_insecure {
        eprintln!("════════════════════════════════════════════════════════════");
        eprintln!("  ⚠  INSECURE DEV MODE: DNSSEC validation is DISABLED.");
        eprintln!("     Resolved instructions are NOT trustworthy. Never use on");
        eprintln!("     mainnet. This exists for local testing only.");
        eprintln!("════════════════════════════════════════════════════════════");
    }

    match result {
        Ok(resolution) => {
            println!("Name:   {}", resolution.name.display);
            println!("DNS:    {}", resolution.name.dns_name);
            println!(
                "DNSSEC: {}",
                if resolution.dnssec_validated {
                    "valid"
                } else {
                    "NOT validated (insecure dev mode)"
                }
            );
            println!("URI:    {}", resolution.bitcoin_uri);
            println!("Parsed:");
            if let Ok(parsed) = parse_bip321(&resolution.bitcoin_uri) {
                for instr in &parsed.instructions {
                    println!("  - {}", describe(instr));
                }
                if let Some(p) = &parsed.sp_profile {
                    println!("  - SatsPath profile pointer: {p}");
                }
            }
            match resolution.ttl_seconds {
                Some(ttl) => println!("TTL:    {ttl} seconds"),
                None => println!("TTL:    (unspecified)"),
            }
            for w in &resolution.warnings {
                println!("Warning: {w}");
            }
            println!();
            println!("MAINNET PREVIEW ONLY");
            println!("No funds moved.");
            println!("No transaction signed.");
            println!("No transaction broadcast.");
        }
        Err(e) => {
            println!("Resolution failed: {e}");
            if !allow_insecure {
                println!();
                println!("SatsPath fails closed in Strict mode: BIP-353 records must pass");
                println!("local cryptographic DNSSEC validation against ICANN root trust");
                println!(
                    "anchors. For local testing only, re-run with --allow-insecure-dns-for-dev."
                );
            }
        }
    }
    Ok(())
}

pub async fn cmd_dns_ark_handoff(
    name: &str,
    amount_sats: u64,
    network: &str,
    asp: &str,
    asp_key: &str,
) -> Result<()> {
    use satspath_router::ark::{ArkNetwork, LiveArkAspClient};

    satspath_core::validation::validate_amount_sats(amount_sats)?;
    satspath_core::validation::validate_compressed_pubkey(asp_key)?;
    satspath_core::ark::validate_ark_server_url(asp)?;
    let network = ArkNetwork::from_asp_name(network)?;
    anyhow::ensure!(
        network != ArkNetwork::Bitcoin,
        "Ark DNS handoffs currently require a test network"
    );
    let pin = asp_key.parse::<secp256k1::PublicKey>()?;
    let resolver = HickoryDnssecTxtResolver::new();
    let resolution = resolve_bip353_with(
        &resolver,
        name,
        DnssecPolicy::Strict,
        chrono::Utc::now().timestamp(),
    )
    .await?;
    let discovery = LiveArkAspClient::new(asp, network)
        .get_asp_discovery()
        .await?;
    let request = HandoffRequest {
        alias: name.into(),
        amount_sats,
        network,
        rail: HandoffRail::Ark,
    };
    let handoff_uri = satspath_router::sdk_ark::prepare_ark_dns_handoff_at(
        &request,
        &resolution,
        &discovery,
        pin,
        chrono::Utc::now().timestamp(),
    )?
    .payment_uri;
    println!(
        "{}",
        serde_json::json!({
            "status": "ark_handoff",
            "resolution": resolution,
            "amount_sats": amount_sats,
            "network": discovery.info().network,
            "handoff_uri": handoff_uri,
        })
    );
    Ok(())
}

#[derive(Serialize)]
struct OnchainReport<'a> {
    status: &'static str,
    resolution: &'a Bip353Resolution,
    amount_sats: u64,
    network: Network,
    handoff_uri: String,
}

pub async fn cmd_dns_silent_handoff(name: &str, amount_sats: u64, network: Network) -> Result<()> {
    satspath_core::validation::validate_amount_sats(amount_sats)?;
    let resolution = resolve_bip353(name).await?;
    let request = HandoffRequest {
        alias: name.into(),
        amount_sats,
        network,
        rail: HandoffRail::SilentPayment,
    };
    let handoff_uri =
        prepare_bip353_handoff_at(&request, &resolution, chrono::Utc::now().timestamp())?
            .payment_uri;
    println!(
        "{}",
        serde_json::json!({
            "status": "silent_payment_handoff",
            "resolution": resolution,
            "amount_sats": amount_sats,
            "network": network,
            "handoff_uri": handoff_uri,
        })
    );
    Ok(())
}

fn onchain_report(
    resolution: &Bip353Resolution,
    amount_sats: u64,
    network: Network,
    now: i64,
) -> Result<OnchainReport<'_>> {
    let request = HandoffRequest {
        alias: resolution.name.display.clone(),
        amount_sats,
        network,
        rail: HandoffRail::Onchain,
    };
    let handoff = prepare_bip353_handoff_at(&request, resolution, now)?;
    Ok(OnchainReport {
        status: "onchain_handoff",
        resolution,
        amount_sats,
        network,
        handoff_uri: handoff.payment_uri,
    })
}

fn describe(instr: &Bip321Instruction) -> String {
    match instr {
        Bip321Instruction::Onchain {
            address,
            amount_btc,
        } => match amount_btc {
            Some(a) => format!("on-chain address {address} (amount {a} BTC)"),
            None => format!("on-chain address {address}"),
        },
        Bip321Instruction::LightningBolt11 { .. } => "Lightning BOLT11 invoice".into(),
        Bip321Instruction::Bolt12Offer { .. } => "Lightning BOLT12 offer".into(),
        Bip321Instruction::SilentPayment { .. } => "Silent Payment address (preview)".into(),
        Bip321Instruction::ArkAddress { .. } => "Ark address (requires ASP verification)".into(),
        Bip321Instruction::Unknown { key, required, .. } => {
            format!("unknown parameter '{key}' (required={required})")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn direct_onchain_flags_require_a_network_and_disallow_insecure_dns() {
        let command = ["satspath", "dns", "resolve", "alice@example.com"];
        let amount = ["--onchain-amount-sats", "1"];
        let network = ["--network", "bitcoin"];
        let valid = [&command[..], &amount, &network].concat();
        assert!(crate::Cli::try_parse_from(valid.iter()).is_ok());
        assert!(crate::Cli::try_parse_from([&command[..], &amount].concat()).is_err());
        assert!(crate::Cli::try_parse_from([&command[..], &network].concat()).is_err());
        assert!(crate::Cli::try_parse_from(
            valid.into_iter().chain(["--allow-insecure-dns-for-dev"])
        )
        .is_err());
    }

    #[test]
    fn direct_onchain_report_binds_one_sat_without_claiming_profile_ownership() {
        let address = "bc1qztwy6xen3zdtt7z0vrgapmjtfz8acjkfp5fp7l";
        let resolution = Bip353Resolution {
            name: satspath_core::bip353::parse_bip353_name("alice@example.com").unwrap(),
            bitcoin_uri: format!("bitcoin:{address}"),
            dnssec_validated: true,
            ttl_seconds: Some(300),
            resolved_at: 1_700_000_000,
            warnings: vec![],
        };
        let report =
            onchain_report(&resolution, 1, Network::Bitcoin, resolution.resolved_at).unwrap();
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(
            json["handoff_uri"],
            format!("bitcoin:{address}?amount=0.00000001")
        );
        assert_eq!(json["amount_sats"], 1);
        assert_eq!(json["resolution"]["dnssec_validated"], true);
        assert!(json.get("ownership").is_none());
    }
}
