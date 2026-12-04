//! Offline independent consumer of an on-chain or BOLT11 QuoteResponse. This checks the
//! handoff contract, not remote identity authority, and cannot authorize a spend.

use anyhow::{ensure, Result};
use satspath_core::{
    privacy::{canonical_identifier, validate_ascii_identifier},
    PaymentMethod,
};
use satspath_router::QuoteResponse;
use std::{io::Read, path::Path};

pub fn cmd_check_handoff(
    path: &Path,
    recipient: &str,
    destination: &str,
    amount: u64,
    network: &str,
) -> Result<()> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(50 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 50 * 1024, "quote exceeds 50 KiB");
    let quote: QuoteResponse = serde_json::from_slice(&bytes)?;
    let payload = check(&quote, recipient, destination, amount, network)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "valid_handoff", "mode": "preview_only", "payment_payload": payload,
            "amount_sats": amount, "network": network,
            "destination": destination,
            "identity_authority_verified_by_this_command": false,
            "requires_host_wallet_approval": true, "approval_granted": false,
            "signs_transactions": false, "broadcasts_transactions": false,
        })
    );
    Ok(())
}

fn check<'a>(
    quote: &'a QuoteResponse,
    expected: &str,
    destination: &str,
    amount: u64,
    network: &str,
) -> Result<&'a str> {
    satspath_core::validation::validate_amount_sats(amount)?;
    ensure!(
        matches!(
            network,
            "mainnet" | "bitcoin" | "testnet" | "signet" | "regtest"
        ),
        "unsupported network"
    );
    let QuoteResponse::Ok {
        recipient,
        selected_method,
        qr,
        ..
    } = quote
    else {
        anyhow::bail!("only a successful quote can carry a handoff");
    };
    validate_ascii_identifier(expected)?;
    validate_ascii_identifier(&recipient.alias)?;
    ensure!(!expected.trim().is_empty(), "recipient must not be empty");
    ensure!(
        canonical_identifier(&recipient.alias) == canonical_identifier(expected),
        "recipient mismatch"
    );
    ensure!(
        recipient.profile_signature_verified,
        "quote does not report profile signature verification"
    );
    match selected_method {
        PaymentMethod::Onchain {
            silent_payment_pubkey: None,
            ..
        } => {
            satspath_router::handoff::validate_payload(selected_method, qr, network, Some(amount))?;
            ensure!(
                satspath_core::bip321::parse_bip321(qr)?.address.as_deref() == Some(destination),
                "destination mismatch against payer bounds"
            );
        }
        PaymentMethod::Lightning {
            receiver_pubkey: Some(receiver),
            ..
        } => {
            satspath_core::validation::validate_compressed_pubkey(destination)?;
            let expected = destination.parse::<secp256k1::PublicKey>()?;
            let quoted = receiver.parse::<secp256k1::PublicKey>()?;
            ensure!(
                expected == quoted,
                "receiver key mismatch against payer bounds"
            );
            satspath_router::handoff::validate_payload(selected_method, qr, network, Some(amount))?;
        }
        _ => anyhow::bail!("expected a standard on-chain handoff or a payee-bound BOLT11 invoice"),
    }
    Ok(qr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use satspath_core::{BitcoinNetwork, PaymentMethod};
    use satspath_router::QuoteRecipient;

    #[test]
    fn independent_contract_checker_rejects_wrong_payer_bounds() {
        let quote = QuoteResponse::Ok {
            recipient: QuoteRecipient {
                alias: "alice@example.com".into(),
                verified: true,
                profile_signature_verified: true,
                identifier_verified: false,
                identifier_verification: "not attested".into(),
                fingerprint: None,
            },
            selected_method: PaymentMethod::Onchain {
                label: "Bitcoin".into(),
                network: BitcoinNetwork::Mainnet,
                address: Some("1BoatSLRHtKNngkdXEeobR76b53LETtpyT".into()),
                silent_payment_pubkey: None,
                pubkey_hint: None,
                descriptor_hint: None,
                address_list: vec![],
            },
            fee_sats: None,
            eta: None,
            reason: "test".into(),
            qr: "bitcoin:1BoatSLRHtKNngkdXEeobR76b53LETtpyT?amount=0.00021001".into(),
            execution: None,
            wallet_hint: None,
        };
        let destination = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
        assert!(check(&quote, "alice@example.com", destination, 21_001, "mainnet").is_ok());
        for invalid in ["", "  ", "alíce@example.com"] {
            let mut invalid_quote = quote.clone();
            if let QuoteResponse::Ok { recipient, .. } = &mut invalid_quote {
                recipient.alias = invalid.into();
            }
            assert!(check(&invalid_quote, invalid, destination, 21_001, "mainnet").is_err());
        }
        let mut unverified = quote.clone();
        if let QuoteResponse::Ok { recipient, .. } = &mut unverified {
            recipient.profile_signature_verified = false;
        }
        let error = check(
            &unverified,
            "alice@example.com",
            destination,
            21_001,
            "mainnet",
        )
        .unwrap_err();
        assert!(error.to_string().contains("profile signature verification"));
        assert!(check(&quote, "alice@example.com", "attacker", 21_001, "mainnet").is_err());
        for (alias, amount, network) in [
            ("bob@example.com", 21_001, "mainnet"),
            ("alice@example.com", 21_000, "mainnet"),
            ("alice@example.com", 21_001, "regtest"),
            ("alice@example.com", 21_001, "unknown"),
        ] {
            assert!(check(&quote, alias, destination, amount, network).is_err());
        }
        assert!(check(
            &QuoteResponse::NoRoute {
                reason: "unverified".into()
            },
            "alice@example.com",
            destination,
            21_001,
            "mainnet"
        )
        .is_err());
    }

    #[test]
    fn independent_bolt11_check_requires_payer_supplied_key_amount_network_and_expiry() {
        use bitcoin::{
            hashes::{sha256, Hash},
            secp256k1::{PublicKey, Secp256k1, SecretKey},
        };
        use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
        use std::time::{Duration, SystemTime};

        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[7; 32]).unwrap();
        let public = PublicKey::from_secret_key(&secp, &secret);
        let other = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[8; 32]).unwrap());
        let make_quote = |expired: bool| {
            let timestamp = if expired {
                SystemTime::now() - Duration::from_secs(3600)
            } else {
                SystemTime::now()
            };
            let invoice = InvoiceBuilder::new(Currency::BitcoinTestnet)
                .description("fixture".into())
                .payment_hash(sha256::Hash::hash(&[1; 32]))
                .payment_secret(PaymentSecret([2; 32]))
                .min_final_cltv_expiry_delta(18)
                .amount_milli_satoshis(1_000_000)
                .timestamp(timestamp)
                .expiry_time(Duration::from_secs(300))
                .build_signed(|message| secp.sign_ecdsa_recoverable(message, &secret))
                .unwrap();
            QuoteResponse::Ok {
                recipient: QuoteRecipient {
                    alias: "alice@example.com".into(),
                    verified: true,
                    profile_signature_verified: true,
                    identifier_verified: true,
                    identifier_verification: "fixture".into(),
                    fingerprint: None,
                },
                selected_method: PaymentMethod::Lightning {
                    label: "Lightning".into(),
                    lightning_address: Some("alice@example.com".into()),
                    lnurl: None,
                    bolt12: None,
                    receiver_pubkey: Some(public.to_string()),
                },
                fee_sats: None,
                eta: None,
                reason: "fixture".into(),
                qr: invoice.to_string(),
                execution: None,
                wallet_hint: None,
            }
        };
        let quote = make_quote(false);
        assert!(check(
            &quote,
            "alice@example.com",
            &public.to_string(),
            1000,
            "testnet"
        )
        .is_ok());
        assert!(check(
            &quote,
            "alice@example.com",
            &other.to_string(),
            1000,
            "testnet"
        )
        .is_err());
        assert!(check(
            &quote,
            "alice@example.com",
            &public.to_string(),
            999,
            "testnet"
        )
        .is_err());
        assert!(check(
            &quote,
            "alice@example.com",
            &public.to_string(),
            1000,
            "signet"
        )
        .is_err());
        assert!(check(
            &make_quote(true),
            "alice@example.com",
            &public.to_string(),
            1000,
            "testnet"
        )
        .is_err());
    }
}
