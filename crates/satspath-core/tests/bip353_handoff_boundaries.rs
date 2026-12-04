use bitcoin::Network;
use satspath_core::bip353::{resolve_bip353_with, DnsTxtRecord, DnssecPolicy, MockDnsTxtResolver};
use satspath_core::Bip353Resolution;

const NOW: i64 = 1_700_000_000;

async fn authenticated_fixture(uri: String, resolved_at: i64, ttl: u32) -> Bip353Resolution {
    let mut resolver = MockDnsTxtResolver::new();
    resolver.insert(
        "rail-audit.user._bitcoin-payment.example.com",
        DnsTxtRecord {
            strings: vec![uri],
            dnssec_validated: true,
            ttl_seconds: Some(ttl),
        },
    );
    resolve_bip353_with(
        &resolver,
        "rail-audit@example.com",
        DnssecPolicy::Strict,
        resolved_at,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn expired_dns_onchain_resolution_must_not_make_a_handoff() {
    let mut resolved = authenticated_fixture(
        "bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".into(),
        NOW - 30,
        30,
    )
    .await;
    assert!(resolved
        .onchain_address_at(1_000, Network::Bitcoin, NOW - 1)
        .is_ok());
    assert!(resolved
        .onchain_address_at(1_000, Network::Bitcoin, NOW)
        .is_err());
    assert!(resolved
        .onchain_address_at(1_000, Network::Bitcoin, NOW - 31)
        .is_err());
    resolved.ttl_seconds = None;
    assert!(resolved
        .onchain_address_at(1_000, Network::Bitcoin, NOW - 1)
        .is_err());
    resolved.ttl_seconds = Some(0);
    assert!(resolved
        .onchain_address_at(1_000, Network::Bitcoin, NOW - 30)
        .is_err());
}

#[tokio::test]
async fn direct_regtest_onchain_must_match_the_wallet_handoff_network_policy() {
    let resolved = authenticated_fixture(
        "bitcoin:mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn".into(),
        NOW,
        300,
    )
    .await;
    let address = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn"
        .parse::<bitcoin::Address<_>>()
        .unwrap();
    assert!(address.is_valid_for_network(Network::Regtest));
    assert!(address.is_valid_for_network(Network::Testnet));
    assert!(
        resolved.onchain_address_at(1_000, Network::Regtest, NOW).is_err(),
        "direct DNS accepts an ambiguous legacy regtest/testnet address rejected by the quote handoff"
    );
}

#[tokio::test]
async fn expired_dns_silent_payment_resolution_must_not_make_a_handoff() {
    use bech32::ToBase32;
    use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
    let secp = Secp256k1::new();
    let scan = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[2; 32]).unwrap());
    let spend = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[3; 32]).unwrap());
    let mut data = vec![bech32::u5::try_from_u8(0).unwrap()];
    data.extend([scan.serialize(), spend.serialize()].concat().to_base32());
    let address = bech32::encode("sprt", &data, bech32::Variant::Bech32m).unwrap();
    let resolved = authenticated_fixture(format!("bitcoin:?sp={address}"), NOW - 30, 30).await;
    assert!(resolved
        .silent_payment_address_at(1_000, Network::Regtest, NOW - 1)
        .is_ok());
    assert!(
        resolved
            .silent_payment_address_at(1_000, Network::Regtest, NOW)
            .is_err(),
        "Silent Payments handoff accepted a trusted ten-minute-old resolution with a 30-second TTL"
    );
}
