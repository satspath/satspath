// The same golden delivery cases run against native Rust and compiled WASM.
use bitcoin::Network;
use satspath_core::{
    bolt12::parse_bolt12_invoice,
    parse_bip353_name,
    sdk_ark::{prepare_ark_dns_handoff_at, ArkAspDiscovery, ArkNetwork},
    sdk_bolt12::prepare_bolt12_dns_handoff_at,
    sdk_handoff::{
        prepare_bip353_handoff_at, prepare_signed_profile_handoff_at, HandoffRail, HandoffRequest,
    },
    sdk_lightning::lightning_handoff_terms_at,
    Bip353Resolution, SignedPaymentProfile,
};
use serde_json::{json, Value};

const NOW: i64 = 1_700_000_000;

fn trusted_dns_fixture(uri: String, now: i64) -> Bip353Resolution {
    Bip353Resolution {
        name: parse_bip353_name("alice@example.com").unwrap(),
        bitcoin_uri: uri,
        // This exercises the wallet delivery boundary after a successful resolver lookup.
        dnssec_validated: true,
        ttl_seconds: Some(300),
        resolved_at: now,
        warnings: vec![],
    }
}

fn dns_output(rail: &str, network: &str, amount: u64, payload: &str, expiry: i64) -> Value {
    json!({
        "alias": "₿alice@example.com", "amount_sats": amount, "network": network,
        "rail": rail, "payment_uri": payload,
        "proof": {
            "source": "dnssec", "dns_name": "alice.user._bitcoin-payment.example.com",
            "expires_at": expiry
        }
    })
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn onchain_and_silent_deliver_identical_wallet_payloads() {
    let onchain: SignedPaymentProfile =
        serde_json::from_str(include_str!("sdk-signed-onchain.json")).unwrap();
    let request = HandoffRequest {
        alias: onchain.profile.alias.clone(),
        amount_sats: 1,
        network: Network::Regtest,
        rail: HandoffRail::Onchain,
    };
    let pin = &onchain.profile.identity_pubkey;
    let prepared = prepare_signed_profile_handoff_at(&request, &onchain, pin, NOW).unwrap();
    let satspath_core::PaymentMethod::Onchain {
        address: Some(address),
        ..
    } = &onchain.profile.methods[0]
    else {
        panic!("fixture requires an on-chain address")
    };
    assert_eq!(
        prepared.payment_uri,
        format!("bitcoin:{address}?amount=0.00000001")
    );
    assert_eq!(prepared.amount_sats, 1);
    assert_eq!(prepared.network, Network::Regtest);

    let vectors: Value = serde_json::from_str(include_str!("v1.json")).unwrap();
    let uri = vectors["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vector| vector["id"] == "silent-valid-mainnet")
        .unwrap()["input"]["uri"]
        .as_str()
        .unwrap();
    let resolution = trusted_dns_fixture(uri.into(), NOW);
    let mut request = HandoffRequest {
        alias: "alice@example.com".into(),
        amount_sats: 1_000,
        network: Network::Bitcoin,
        rail: HandoffRail::SilentPayment,
    };
    let output = prepare_bip353_handoff_at(&request, &resolution, NOW).unwrap();
    assert_eq!(
        serde_json::to_value(output).unwrap(),
        dns_output(
            "silent_payment",
            "bitcoin",
            1_000,
            &format!("{uri}&amount=0.00001000"),
            NOW + 300
        )
    );
    request.network = Network::Testnet;
    assert!(prepare_bip353_handoff_at(&request, &resolution, NOW).is_err());
    request.network = Network::Bitcoin;
    assert!(prepare_bip353_handoff_at(&request, &resolution, NOW + 300).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn lightning_delivers_the_bound_signet_invoice() {
    let fixture: Value = serde_json::from_str(include_str!("sdk-signed-lightning.json")).unwrap();
    let signed: SignedPaymentProfile = serde_json::from_value(fixture["signed"].clone()).unwrap();
    let request = HandoffRequest {
        alias: signed.profile.alias.clone(),
        amount_sats: 2_500,
        network: Network::Signet,
        rail: HandoffRail::Lightning,
    };
    let invoice = fixture["invoice"].as_str().unwrap();
    let output = lightning_handoff_terms_at(
        &request,
        &signed,
        &signed.profile.identity_pubkey,
        fixture["receiver"].as_str().unwrap(),
        NOW,
    )
    .unwrap()
    .verify_ownership_at(fixture["proof_body"].as_str().unwrap(), NOW)
    .unwrap()
    .finish_at(invoice.into(), NOW)
    .unwrap();
    assert_eq!(output.payment_uri, invoice);
    assert_eq!(output.amount_sats, 2_500);
    assert_eq!(output.network, Network::Signet);
    assert_eq!(output.rail, HandoffRail::Lightning);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn bolt12_delivers_the_exact_cln_invoice() {
    let wire: Value = serde_json::from_str(include_str!(
        "../../satspath-core/tests/fixtures/bolt12-cln-regtest.json"
    ))
    .unwrap();
    let offer = wire["offer"].as_str().unwrap();
    let payload = wire["invoice"].as_str().unwrap();
    let invoice = parse_bolt12_invoice(payload).unwrap();
    let now = i64::try_from(invoice.created_at).unwrap();
    let resolution = trusted_dns_fixture(format!("bitcoin:?lno={offer}"), now);
    let output = prepare_bolt12_dns_handoff_at(&resolution, &invoice, 2_500, Network::Regtest, now)
        .unwrap()
        .into_prepared()
        .unwrap();
    assert_eq!(
        serde_json::to_value(output).unwrap(),
        dns_output("bolt12", "regtest", 2_500, payload, now + 300)
    );
    assert!(
        prepare_bolt12_dns_handoff_at(&resolution, &invoice, 2_501, Network::Regtest, now).is_err()
    );
    assert!(
        prepare_bolt12_dns_handoff_at(&resolution, &invoice, 2_500, Network::Signet, now).is_err()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn ark_delivers_the_uri_with_a_pinned_mutinynet_operator() {
    // Public pilot receiver. The ASP policy here is a deterministic test fixture.
    let address = "tark1qqcpq7yq3e8hhsx6ml3fud93m7827qggaurtzu3zwsr4a0qs0gf853a2905g6r4ca0xluklz2tc9mj6fx83jt0q9ym6ggt2excluwj3p5m4mdt";
    let operator = "03301078808e4f7bc0dadfe29e34b1df8eaf0108ef06b1722274075ebc107a127a";
    let resolution = trusted_dns_fixture(format!("bitcoin:?ark={address}"), NOW);
    let wire = json!({
        "signerPubkey": operator, "network": "mutinynet", "unilateralExitDelay": "2048",
        "dust": "330", "vtxoMinAmount": "500", "vtxoMaxAmount": "30000",
        "fees": {"intentFee": {"offchainInput": "0", "offchainOutput": "0",
            "onchainInput": "0", "onchainOutput": "0"}, "txFeeRate": "0"}
    });
    let discovery = ArkAspDiscovery::from_arkd_json(wire.to_string().as_bytes()).unwrap();
    let mut request = HandoffRequest {
        alias: "alice@example.com".into(),
        amount_sats: 21_000,
        network: ArkNetwork::Mutinynet,
        rail: HandoffRail::Ark,
    };
    let pin = operator.parse().unwrap();
    let output = prepare_ark_dns_handoff_at(&request, &resolution, &discovery, pin, NOW).unwrap();
    assert_eq!(
        serde_json::to_value(output).unwrap(),
        dns_output(
            "ark",
            "mutinynet",
            21_000,
            &format!("bitcoin:?ark={address}&amount=0.00021000"),
            NOW + 300
        )
    );
    request.amount_sats = 499;
    assert!(prepare_ark_dns_handoff_at(&request, &resolution, &discovery, pin, NOW).is_err());
    request.amount_sats = 21_000;
    request.network = ArkNetwork::Signet;
    assert!(prepare_ark_dns_handoff_at(&request, &resolution, &discovery, pin, NOW).is_err());
    request.network = ArkNetwork::Mutinynet;
    let other = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        .parse()
        .unwrap();
    assert!(prepare_ark_dns_handoff_at(&request, &resolution, &discovery, other, NOW).is_err());
}
