use std::time::{Duration, UNIX_EPOCH};

use bitcoin::{
    hashes::{sha256, Hash},
    secp256k1::{PublicKey, Secp256k1, SecretKey},
};
use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
use satspath_core::PaymentMethod;
use satspath_router::{
    direct_fees::{select_lowest_direct_fee, DirectFeeQuote, DirectFeeRequest},
    PaymentUrgency, QuoteRecipient, QuoteResponse, SenderCapabilities,
};

#[test]
fn fee_comparison_checks_invoice_expiry_at_the_supplied_comparison_time() {
    let issued_at = 1_700_000_000;
    let secret = SecretKey::from_slice(&[7; 32]).unwrap();
    let secp = Secp256k1::new();
    let invoice = InvoiceBuilder::new(Currency::Regtest)
        .description("rail audit fixture".into())
        .payment_hash(sha256::Hash::hash(b"rail audit fixture"))
        .payment_secret(PaymentSecret([8; 32]))
        .timestamp(UNIX_EPOCH + Duration::from_secs(issued_at))
        .expiry_time(Duration::from_secs(120))
        .min_final_cltv_expiry_delta(18)
        .amount_milli_satoshis(1_000_000)
        .build_signed(|msg| secp.sign_ecdsa_recoverable(msg, &secret))
        .unwrap();
    let handoff = QuoteResponse::Ok {
        recipient: QuoteRecipient {
            alias: "receiver@example.com".into(),
            verified: true,
            profile_signature_verified: true,
            identifier_verified: true,
            identifier_verification: "trusted fixture".into(),
            fingerprint: None,
        },
        selected_method: PaymentMethod::Lightning {
            label: "Lightning".into(),
            lightning_address: Some("receiver@example.com".into()),
            lnurl: None,
            bolt12: None,
            receiver_pubkey: Some(PublicKey::from_secret_key(&secp, &secret).to_string()),
        },
        fee_sats: None,
        eta: None,
        reason: "trusted fixture".into(),
        qr: invoice.to_string(),
        execution: None,
        wallet_hint: None,
    };
    let sender = SenderCapabilities {
        has_onchain: false,
        has_lightning: true,
        ark_server: None,
    };
    let now = invoice.expires_at().unwrap().as_secs();
    let mut request = DirectFeeRequest {
        recipient: "receiver@example.com",
        network: "regtest",
        amount_sats: 1_000,
        urgency: PaymentUrgency::Normal,
        now,
        max_fee_msats: 1,
        sender: &sender,
        sender_ark_operator: None,
    };
    let candidates = [DirectFeeQuote {
        handoff: &handoff,
        network: "regtest",
        amount_sats: 1_000,
        urgency: PaymentUrgency::Normal,
        available: true,
        total_fee_msats: Some(0),
        fee_source: "trusted fixture",
        quoted_at: now - 60,
        expires_at: now + 10,
    }];
    assert!(
        select_lowest_direct_fee(&request, &candidates)
            .unwrap()
            .is_none(),
        "selector chose an invoice expired at DirectFeeRequest.now"
    );
    request.now = now - 59;
    assert!(select_lowest_direct_fee(&request, &candidates)
        .unwrap()
        .is_none());
    request.now = now - 60;
    assert!(select_lowest_direct_fee(&request, &candidates)
        .unwrap()
        .is_some());
}
