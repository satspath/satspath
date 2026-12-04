//! `satspath dns resolve` — BIP-353 DNS payment-instruction resolution.
//!
//! Mainnet **preview** only: resolves and displays public payment instructions.
//! It never pays, signs, or broadcasts. Strict DNSSEC is the default; the
//! `--allow-insecure-dns-for-dev` flag drops to an insecure dev mode with loud
//! warnings and must never be used on mainnet.

use anyhow::Result;

use satspath_core::bip321::{parse_bip321, Bip321Instruction};
use satspath_core::bip353::{
    resolve_bip353_with, DnssecPolicy, DohTxtResolver, HickoryDnssecTxtResolver,
};

/// Resolve and print a BIP-353 DNS payment instruction with local DNSSEC validation by default.
///
/// `allow_insecure` uses DoH without DNSSEC validation for development. `json`
/// selects JSON output; otherwise prints a human-readable preview. Resolution
/// failures are printed and return `Ok(())`; JSON serialization errors propagate.
pub async fn cmd_dns_resolve(name: &str, json: bool, allow_insecure: bool) -> Result<()> {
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
        let resolver = HickoryDnssecTxtResolver::new();
        resolve_bip353_with(&resolver, name, policy, now).await
    };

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
    let info = LiveArkAspClient::new(asp, network).get_asp_info().await?;
    let handoff_uri = satspath_router::ark_receive::ark_handoff_from_bip353(
        &resolution,
        amount_sats,
        network,
        pin,
        &info,
    )?;
    println!(
        "{}",
        serde_json::json!({
            "status": "ark_handoff",
            "resolution": resolution,
            "amount_sats": amount_sats,
            "network": info.network,
            "handoff_uri": handoff_uri,
        })
    );
    Ok(())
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
