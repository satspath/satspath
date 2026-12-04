use satspath_sdk::{validate_payload, BitcoinNetwork, PaymentMethod};

fn main() {
    let address = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
    let method = PaymentMethod::Onchain {
        label: "Bitcoin".into(),
        network: BitcoinNetwork::Mainnet,
        address: Some(address.into()),
        silent_payment_pubkey: None,
        pubkey_hint: None,
        descriptor_hint: None,
        address_list: vec![],
    };
    let uri = format!("bitcoin:{address}?amount=0.00021000");
    validate_payload(&method, &uri, "bitcoin", Some(21_000)).expect("valid on-chain handoff");
    assert!(validate_payload(&method, &uri, "bitcoin", Some(21_001)).is_err());
}
