//! Typed SDK handoffs for DNSSEC-authenticated Ark instructions.

use bitcoin::secp256k1::PublicKey;
use satspath_core::{
    sdk_handoff::{HandoffError, HandoffRequest, PreparedHandoff},
    SatsPathError,
};

use crate::ark::{ArkAspDiscovery, LiveArkAspClient};
use satspath_core::sdk_ark::validate_request;
pub use satspath_core::sdk_ark::{prepare_ark_dns_handoff_at, ArkNetwork};

async fn discover_ark_asp(
    client: &LiveArkAspClient,
    network: ArkNetwork,
) -> Result<ArkAspDiscovery, HandoffError> {
    let discovery = match network {
        ArkNetwork::Bitcoin => client.get_mainnet_preview_discovery().await,
        _ => client.get_asp_discovery().await,
    };
    discovery
        .map_err(|error| HandoffError::Resolution(SatsPathError::NetworkError(error.to_string())))
}

/// Resolve the name with strict DNSSEC and discover the independently pinned ASP.
/// On mainnet, this performs read-only `/v1/info` discovery without enabling execution.
pub async fn resolve_ark_dns_handoff(
    request: &HandoffRequest<ArkNetwork>,
    asp_origin: &str,
    operator_pin: PublicKey,
) -> Result<PreparedHandoff<ArkNetwork>, HandoffError> {
    validate_request(request)?;
    let resolution = satspath_core::bip353::resolve_bip353(&request.alias)
        .await
        .map_err(HandoffError::Resolution)?;
    let client = LiveArkAspClient::new(asp_origin, request.network);
    let discovery = discover_ark_asp(&client, request.network).await?;
    prepare_ark_dns_handoff_at(
        request,
        &resolution,
        &discovery,
        operator_pin,
        chrono::Utc::now().timestamp(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::Parity;
    use satspath_core::{
        bip353::{parse_bip353_name, Bip353Resolution},
        sdk_handoff::{HandoffProof, HandoffRail},
    };

    // Public fixture from https://docs.arkadeos.com/wallets/getting-started/addresses
    const MAINNET_ARK_ADDRESS: &str = "ark1qzpq904am6clw3pgqwyh4p02708fy4xs0hcpwt7rwfdttuxsjameetl3ujgrw8089sl27rtp79aqcl0xspkahwnm4teg5lmhe47pxulw9m6rn8";
    // Public compressed secp256k1 fixture point (reused from ark/tests.rs).
    const OTHER_OPERATOR_PUBKEY: &str =
        "03c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    const NOW: i64 = 1_700_000_000;

    fn mainnet_operator() -> PublicKey {
        let (mainnet, operator, _) = satspath_handoff::ark_address(MAINNET_ARK_ADDRESS).unwrap();
        assert!(mainnet);
        operator.public_key(Parity::Even)
    }

    fn arkd_info(network: &str, signer_pubkey: &str) -> serde_json::Value {
        serde_json::json!({
            "signerPubkey": signer_pubkey,
            "network": network,
            "sessionDuration": "10",
            "unilateralExitDelay": "512",
            "dust": "330",
            "vtxoMinAmount": "1000",
            "vtxoMaxAmount": "2000",
            "fees": {
                "intentFee": {
                    "offchainInput": "0",
                    "offchainOutput": "amount * 0.001",
                    "onchainInput": "250",
                    "onchainOutput": "350",
                },
                "txFeeRate": "1.5",
            },
        })
    }

    fn assert_network_mismatch(error: HandoffError) {
        match error {
            HandoffError::Resolution(SatsPathError::NetworkError(message)) => {
                assert!(message.contains("network"), "{message}");
            }
            other => panic!("expected network error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn mainnet_dns_handoff_discovery_keeps_execution_opt_in_disabled() {
        let operator = mainnet_operator();
        let operator_hex = operator.to_string();
        let other_operator: PublicKey = OTHER_OPERATOR_PUBKEY.parse().unwrap();
        let request = HandoffRequest {
            alias: "alice@example.com".into(),
            amount_sats: 1_000,
            network: ArkNetwork::Bitcoin,
            rail: HandoffRail::Ark,
        };
        let resolution = Bip353Resolution {
            name: parse_bip353_name(&request.alias).unwrap(),
            bitcoin_uri: format!("bitcoin:?ark={MAINNET_ARK_ADDRESS}&amount=0.00001000"),
            dnssec_validated: true,
            ttl_seconds: Some(300),
            resolved_at: NOW,
            warnings: Vec::new(),
        };

        for advertised in ["bitcoin", "mainnet"] {
            let mut server = mockito::Server::new_async().await;
            let get_mock = server
                .mock("GET", "/v1/info")
                .with_status(200)
                .with_body(arkd_info(advertised, &operator_hex).to_string())
                .expect(2)
                .create_async()
                .await;
            let post_mock = server
                .mock("POST", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;

            let client = LiveArkAspClient::new_for_test(server.url(), ArkNetwork::Bitcoin);
            let discovery = discover_ark_asp(&client, request.network).await.unwrap();
            let prepared =
                prepare_ark_dns_handoff_at(&request, &resolution, &discovery, operator, NOW)
                    .unwrap();
            assert_eq!(prepared.alias, "₿alice@example.com");
            assert_eq!(prepared.amount_sats, 1_000);
            assert_eq!(prepared.network, ArkNetwork::Bitcoin);
            assert_eq!(prepared.rail, HandoffRail::Ark);
            assert_eq!(
                prepared.payment_uri,
                format!("bitcoin:?ark={MAINNET_ARK_ADDRESS}&amount=0.00001000")
            );
            assert_eq!(
                prepared.proof,
                HandoffProof::Dnssec {
                    dns_name: "alice.user._bitcoin-payment.example.com".into(),
                    expires_at: NOW + 300,
                }
            );

            // Pin and VTXO limit checks remain enforced against the discovered policy.
            assert!(prepare_ark_dns_handoff_at(
                &request,
                &resolution,
                &discovery,
                other_operator,
                NOW
            )
            .is_err());
            let amountless = Bip353Resolution {
                bitcoin_uri: format!("bitcoin:?ark={MAINNET_ARK_ADDRESS}"),
                ..resolution.clone()
            };
            let below_min = HandoffRequest {
                amount_sats: 999,
                ..request.clone()
            };
            assert!(
                prepare_ark_dns_handoff_at(&below_min, &amountless, &discovery, operator, NOW)
                    .is_err()
            );

            // Execution opt-in must remain off on the same client.
            let exec_err = client.get_asp_discovery().await.unwrap_err();
            assert!(
                exec_err.to_string().contains("explicit opt-in"),
                "{exec_err}"
            );

            get_mock.assert_async().await;
            post_mock.assert_async().await;
        }
    }

    #[tokio::test]
    async fn ark_dns_handoff_discovery_rejects_network_mismatch_and_non_https_origin() {
        let operator_hex = mainnet_operator().to_string();

        for advertised in ["signet", "testnet", "regtest", "mutinynet"] {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", "/v1/info")
                .with_status(200)
                .with_body(arkd_info(advertised, &operator_hex).to_string())
                .expect(1)
                .create_async()
                .await;
            let client = LiveArkAspClient::new_for_test(server.url(), ArkNetwork::Bitcoin);
            assert_network_mismatch(
                discover_ark_asp(&client, ArkNetwork::Bitcoin)
                    .await
                    .unwrap_err(),
            );
            mock.assert_async().await;
        }

        // Non-mainnet path continues using get_asp_discovery and enforces network match.
        let mut server = mockito::Server::new_async().await;
        let signet_mock = server
            .mock("GET", "/v1/info")
            .with_status(200)
            .with_body(arkd_info("signet", &operator_hex).to_string())
            .expect(1)
            .create_async()
            .await;
        let signet_client = LiveArkAspClient::new_for_test(server.url(), ArkNetwork::Signet);
        let signet_discovery = discover_ark_asp(&signet_client, ArkNetwork::Signet)
            .await
            .unwrap();
        assert_eq!(signet_discovery.info().network, "signet");
        signet_mock.assert_async().await;
        signet_mock.remove_async().await;

        let wrong_mainnet_mock = server
            .mock("GET", "/v1/info")
            .with_status(200)
            .with_body(arkd_info("bitcoin", &operator_hex).to_string())
            .expect(1)
            .create_async()
            .await;
        assert_network_mismatch(
            discover_ark_asp(&signet_client, ArkNetwork::Signet)
                .await
                .unwrap_err(),
        );
        wrong_mainnet_mock.assert_async().await;

        // Production constructor still blocks loopback HTTP before sending a request.
        let mut prod_server = mockito::Server::new_async().await;
        let no_http = prod_server
            .mock("GET", "/v1/info")
            .expect(0)
            .create_async()
            .await;
        let production_client = LiveArkAspClient::new(prod_server.url(), ArkNetwork::Bitcoin);
        assert!(matches!(
            discover_ark_asp(&production_client, ArkNetwork::Bitcoin).await,
            Err(HandoffError::Resolution(SatsPathError::NetworkError(_)))
        ));
        no_http.assert_async().await;
    }
}
