//! Compare sender-supplied total fees for independently verified direct handoffs.

use bitcoin::secp256k1::XOnlyPublicKey;
use satspath_core::{privacy::canonical_identifier, PaymentMethod, Result};

use crate::{
    ark_receive::decode_ark_address, handoff::validate_payload_at, PaymentRail, PaymentUrgency,
    QuoteResponse, SenderCapabilities,
};

/// A handoff from the trusted resolver/ownership path with an estimate from
/// the sender's payment client. The client quotes availability and all fees
/// for this precise handoff, amount and urgency.
#[derive(Debug, Clone)]
pub struct DirectFeeQuote<'a> {
    pub handoff: &'a QuoteResponse,
    pub network: &'a str,
    pub amount_sats: u64,
    pub urgency: PaymentUrgency,
    pub available: bool,
    /// Missing estimates cannot compete with an explicitly quoted zero fee.
    pub total_fee_msats: Option<u64>,
    pub fee_source: &'a str,
    pub quoted_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone)]
pub struct DirectFeeRequest<'a> {
    pub recipient: &'a str,
    pub network: &'a str,
    pub amount_sats: u64,
    pub urgency: PaymentUrgency,
    pub now: u64,
    pub max_fee_msats: u64,
    pub sender: &'a SenderCapabilities,
    pub sender_ark_operator: Option<XOnlyPublicKey>,
}

pub struct DirectFeeSelection<'a> {
    pub rail: PaymentRail,
    pub quote: &'a DirectFeeQuote<'a>,
    pub total_fee_msats: u64,
}

/// Rank only valid, mutually supported direct handoffs within the fee cap. On
/// equal fees the caller's candidate order wins. This revalidates the public
/// payload; caller-supplied quote and fee evidence must come from trusted
/// resolution and sender-side estimation, respectively.
pub fn select_lowest_direct_fee<'a>(
    request: &DirectFeeRequest<'_>,
    candidates: &'a [DirectFeeQuote<'a>],
) -> Result<Option<DirectFeeSelection<'a>>> {
    satspath_core::validation::validate_amount_sats(request.amount_sats)?;
    Ok(candidates
        .iter()
        .filter_map(|quote| {
            let (rail, total_fee_msats) = validate_direct_fee(request, quote).ok()?;
            Some(DirectFeeSelection {
                rail,
                quote,
                total_fee_msats,
            })
        })
        .min_by_key(|selection| selection.total_fee_msats))
}

/// Use the same eligibility checks for ranking and for explaining a rejection.
pub fn validate_direct_fee(
    request: &DirectFeeRequest<'_>,
    quote: &DirectFeeQuote<'_>,
) -> std::result::Result<(PaymentRail, u64), &'static str> {
    if quote.amount_sats != request.amount_sats
        || quote.network != request.network
        || quote.urgency != request.urgency
    {
        return Err("Quote does not match the amount, network or urgency");
    }
    if !quote.available {
        return Err("Payer wallet reports this route unavailable");
    }
    if quote.expires_at <= request.now {
        return Err("Quote or payment instruction expired");
    }
    if quote.quoted_at > request.now || quote.fee_source.trim().is_empty() {
        return Err("Quote timestamp or source is invalid");
    }
    let fee = quote.total_fee_msats.ok_or("Missing total fee quote")?;
    if fee > request.max_fee_msats {
        return Err("Total fee exceeds the fee cap");
    }

    let QuoteResponse::Ok {
        recipient,
        selected_method: method,
        qr,
        ..
    } = quote.handoff
    else {
        return Err("Payment instruction unavailable");
    };
    if !recipient.identifier_verified
        || canonical_identifier(&recipient.alias) != canonical_identifier(request.recipient)
    {
        return Err("Recipient could not be verified");
    }

    let rail = match method {
        PaymentMethod::Onchain {
            silent_payment_pubkey: None,
            ..
        } if request.sender.has_onchain => PaymentRail::Onchain,
        PaymentMethod::Lightning { .. } if request.sender.has_lightning => PaymentRail::Lightning,
        PaymentMethod::Ark {
            server,
            opaque_uri: Some(address),
            ..
        } if request.sender.ark_server.as_ref() == Some(server) => {
            let (_, operator, _) =
                decode_ark_address(address).map_err(|_| "Invalid Ark address")?;
            if request.sender_ark_operator != Some(operator) {
                return Err("Payer and recipient use different Ark operators");
            }
            PaymentRail::Ark
        }
        _ => return Err("Payer wallet does not support this payment instruction"),
    };
    validate_payload_at(
        method,
        qr,
        request.network,
        Some(request.amount_sats),
        request.now,
    )
    .map_err(|_| "Payment instruction is invalid or expired")?;
    Ok((rail, fee))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{
        hashes::{sha256, Hash},
        secp256k1::{PublicKey, Secp256k1, SecretKey},
    };
    use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
    use satspath_core::BitcoinNetwork;

    fn quote(method: PaymentMethod, qr: String) -> QuoteResponse {
        QuoteResponse::Ok {
            recipient: crate::QuoteRecipient {
                alias: "truja@example.com".into(),
                verified: true,
                profile_signature_verified: true,
                identifier_verified: true,
                identifier_verification: "fixture".into(),
                fingerprint: None,
            },
            selected_method: method,
            fee_sats: None,
            eta: None,
            reason: "fixture".into(),
            qr,
            execution: None,
            wallet_hint: None,
        }
    }

    #[test]
    fn cheapest_direct_fee_uses_only_fresh_compatible_available_routes() {
        let address = "bc1qztwy6xen3zdtt7z0vrgapmjtfz8acjkfp5fp7l";
        let chain = quote(
            PaymentMethod::Onchain {
                label: "Bitcoin".into(),
                network: BitcoinNetwork::Mainnet,
                address: Some(address.into()),
                silent_payment_pubkey: None,
                pubkey_hint: None,
                descriptor_hint: None,
                address_list: vec![],
            },
            format!("bitcoin:{address}?amount=0.00001000"),
        );

        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[9; 32]).unwrap();
        let invoice = InvoiceBuilder::new(Currency::Bitcoin)
            .description("fixture".into())
            .payment_hash(sha256::Hash::hash(&[1; 32]))
            .payment_secret(PaymentSecret([2; 32]))
            .min_final_cltv_expiry_delta(18)
            .amount_milli_satoshis(1_000_000)
            .current_timestamp()
            .build_signed(|message| secp.sign_ecdsa_recoverable(message, &secret))
            .unwrap();
        let lightning = quote(
            PaymentMethod::Lightning {
                label: "Lightning".into(),
                lightning_address: Some("truja@example.com".into()),
                lnurl: None,
                bolt12: None,
                receiver_pubkey: Some(PublicKey::from_secret_key(&secp, &secret).to_string()),
            },
            invoice.to_string(),
        );

        // Published Arkade SDK address vector.
        let ark_address = "ark1qzpq904am6clw3pgqwyh4p02708fy4xs0hcpwt7rwfdttuxsjameetl3ujgrw8089sl27rtp79aqcl0xspkahwnm4teg5lmhe47pxulw9m6rn8";
        let (_, operator, output) = decode_ark_address(ark_address).unwrap();
        let ark_server = "https://ark.example.com";
        let ark = quote(
            PaymentMethod::Ark {
                label: "Ark".into(),
                server: ark_server.into(),
                pubkey: format!("02{output}"),
                opaque_uri: Some(ark_address.into()),
                vtxo_pointer: None,
                proof: None,
                expires_at: None,
            },
            format!("bitcoin:?ark={ark_address}&amount=0.00001000"),
        );
        let sender = SenderCapabilities {
            has_onchain: true,
            has_lightning: true,
            ark_server: Some(ark_server.into()),
        };
        let mut request = DirectFeeRequest {
            recipient: "truja@example.com",
            network: "mainnet",
            amount_sats: 1000,
            urgency: PaymentUrgency::Normal,
            now: 500,
            max_fee_msats: 1000,
            sender: &sender,
            sender_ark_operator: Some(operator),
        };
        let candidate = |handoff, fee| DirectFeeQuote {
            handoff,
            network: "mainnet",
            amount_sats: 1000,
            urgency: PaymentUrgency::Normal,
            available: true,
            total_fee_msats: fee,
            fee_source: "sender fixture",
            quoted_at: 490,
            expires_at: 510,
        };
        let mut quotes = [
            candidate(&chain, Some(900)),
            candidate(&lightning, Some(11)),
            candidate(&ark, Some(0)),
        ];
        let selected = select_lowest_direct_fee(&request, &quotes)
            .unwrap()
            .unwrap();
        assert_eq!(
            (selected.rail, selected.total_fee_msats),
            (PaymentRail::Ark, 0)
        );

        request.sender_ark_operator = Some(output);
        assert_eq!(
            select_lowest_direct_fee(&request, &quotes)
                .unwrap()
                .unwrap()
                .rail,
            PaymentRail::Lightning
        );
        quotes[1].available = false;
        assert_eq!(
            select_lowest_direct_fee(&request, &quotes)
                .unwrap()
                .unwrap()
                .rail,
            PaymentRail::Onchain
        );

        quotes[1].available = true;
        quotes[1].expires_at = request.now;
        quotes[2].total_fee_msats = None;
        request.sender_ark_operator = Some(operator);
        request.max_fee_msats = 899;
        assert!(select_lowest_direct_fee(&request, &quotes)
            .unwrap()
            .is_none());
        quotes[0].total_fee_msats = Some(500);
        quotes[0].urgency = PaymentUrgency::Urgent;
        assert!(select_lowest_direct_fee(&request, &quotes)
            .unwrap()
            .is_none());
    }
}
