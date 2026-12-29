//! Shared Ark discovery and DNSSEC wallet handoffs.

use crate::{
    bip353::parse_bip353_name,
    sdk_handoff::{HandoffError, HandoffProof, HandoffRail, HandoffRequest, PreparedHandoff},
    validation::{assert_no_private_material, validate_compressed_pubkey},
    Bip353Resolution, SatsPathError,
};
use anyhow::{anyhow, bail, Context, Result};
use bitcoin::{secp256k1::PublicKey, Network};
use serde::{Deserialize, Serialize};

/// SatsPath fee schedule, when supplied by a source with matching semantics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ArkFeeSchedule {
    /// Fixed base fee per VTXO transfer in satoshis.
    pub base_fee_sats: u64,
    /// Proportional fee rate in parts-per-million (ppm).
    pub ppm_rate: u64,
    /// Fixed fee in satoshis for onboarding an on-chain UTXO into the Ark.
    pub onboard_fee_sats: u64,
    /// Fixed fee in satoshis for collaborative redemption (offboarding) to on-chain.
    pub offboard_fee_sats: u64,
}

/// Validated ASP parameters mapped from discovery data with defined semantics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArkAspInfo {
    /// ASP 33-byte compressed secp256k1 public key (hex).
    pub pubkey: String,
    /// Network identifier (`"bitcoin"`, `"testnet"`, `"signet"`, `"regtest"`, or `"mutinynet"`).
    pub network: String,
    /// Interval between rounds, if known. arkd session duration is not an interval.
    pub round_interval_secs: Option<u64>,
    /// VTXO tree lifetime, if known. arkd session duration is not an expiry.
    pub vtxo_tree_expiry: Option<u64>,
    /// Unilateral exit timelock delay (CSV blocks/seconds).
    pub unilateral_exit_delay: u64,
    /// Minimum VTXO output amount (dust limit) in satoshis.
    pub dust_limit_sats: u64,
    /// Optional Taproot boarding descriptor template advertised by the ASP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boarding_descriptor_template: Option<String>,
    /// Fixed/ppm fee parameters, if known. arkd fee expressions do not map to this schedule.
    pub fees: Option<ArkFeeSchedule>,
}

impl ArkAspInfo {
    /// Validate the cryptographic and operational parameters returned by an ASP.
    ///
    /// # Errors
    /// Returns an error if the ASP `pubkey` is not a valid 33-byte compressed secp256k1 key,
    /// if a known `round_interval_secs` or `vtxo_tree_expiry` is zero, if the network is unknown,
    /// or if private material is present.
    pub fn validate(&self) -> Result<()> {
        validate_compressed_pubkey(&self.pubkey)
            .map_err(|e| anyhow!("invalid ASP public key: {e}"))?;
        if self.round_interval_secs == Some(0) {
            anyhow::bail!("ASP round_interval_secs must be greater than 0");
        }
        if self.vtxo_tree_expiry == Some(0) {
            anyhow::bail!("ASP vtxo_tree_expiry must be greater than 0");
        }
        if self.unilateral_exit_delay == 0 {
            anyhow::bail!("ASP unilateral_exit_delay must be greater than 0");
        }
        let net = self.network.trim().to_ascii_lowercase();
        if !matches!(
            net.as_str(),
            "bitcoin" | "mainnet" | "testnet" | "signet" | "regtest" | "mutinynet"
        ) {
            anyhow::bail!("unsupported ASP network: {}", self.network);
        }
        if let Some(ref desc) = self.boarding_descriptor_template {
            assert_no_private_material(desc).map_err(|e| anyhow!("{e}"))?;
        }
        Ok(())
    }

    /// Estimate the total fee in satoshis for an Ark VTXO transfer of `amount_sats`.
    pub fn estimate_transfer_fee(&self, amount_sats: u64) -> Result<u64> {
        let fees = self
            .fees
            .as_ref()
            .context("ASP transfer fee schedule unavailable")?;
        let proportional = amount_sats.saturating_mul(fees.ppm_rate) / 1_000_000;
        Ok(fees.base_fee_sats.saturating_add(proportional))
    }
}

/// ASP metadata and its advertised off-chain output limits.
#[derive(Debug, Clone)]
pub struct ArkAspDiscovery {
    info: ArkAspInfo,
    vtxo_min_sats: u64,
    vtxo_max_sats: Option<u64>,
}

impl ArkAspDiscovery {
    pub fn info(&self) -> &ArkAspInfo {
        &self.info
    }

    pub fn validate_vtxo_amount(&self, amount_sats: u64) -> Result<()> {
        let minimum = self.vtxo_min_sats.max(self.info.dust_limit_sats);
        anyhow::ensure!(
            amount_sats >= minimum,
            "Ark amount is below the ASP minimum of {minimum} sats"
        );
        if let Some(maximum) = self.vtxo_max_sats {
            anyhow::ensure!(
                amount_sats <= maximum,
                "Ark amount exceeds the ASP maximum of {maximum} sats"
            );
        }
        Ok(())
    }
}

/// Subset of arkd v0.9.16 GetInfoResponse used for discovery.
/// Fee expressions are decoded but cannot be translated into a fixed/ppm schedule.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ArkdInfoResponse {
    signer_pubkey: String,
    network: String,
    #[serde(deserialize_with = "deserialize_arkd_int64")]
    unilateral_exit_delay: i64,
    #[serde(deserialize_with = "deserialize_arkd_int64")]
    dust: i64,
    vtxo_min_amount: Option<ArkdAmount>,
    vtxo_max_amount: Option<ArkdAmount>,
    #[serde(rename = "fees")]
    _fees: ArkdFeeInfo,
}

#[derive(Clone, Copy, Deserialize)]
struct ArkdAmount(#[serde(deserialize_with = "deserialize_arkd_int64")] i64);

#[derive(Deserialize)]
struct ArkdFeeInfo {
    #[serde(rename = "intentFee")]
    _intent_fee: ArkdIntentFeeInfo,
    #[serde(rename = "txFeeRate")]
    _tx_fee_rate: String,
}

#[derive(Deserialize)]
struct ArkdIntentFeeInfo {
    #[serde(rename = "offchainInput")]
    _offchain_input: String,
    #[serde(rename = "offchainOutput")]
    _offchain_output: String,
    #[serde(rename = "onchainInput")]
    _onchain_input: String,
    #[serde(rename = "onchainOutput")]
    _onchain_output: String,
}

/// Protobuf JSON encodes int64 as strings, while some gateways emit numbers.
fn deserialize_arkd_int64<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<i64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Int64 {
        Number(i64),
        String(String),
    }
    match Int64::deserialize(deserializer)? {
        Int64::Number(value) => Ok(value),
        Int64::String(value) => value.parse().map_err(serde::de::Error::custom),
    }
}

impl TryFrom<ArkdInfoResponse> for ArkAspInfo {
    type Error = anyhow::Error;

    fn try_from(wire: ArkdInfoResponse) -> Result<Self> {
        Ok(Self {
            pubkey: wire.signer_pubkey,
            network: wire.network,
            round_interval_secs: None,
            vtxo_tree_expiry: None,
            unilateral_exit_delay: wire
                .unilateral_exit_delay
                .try_into()
                .context("ASP unilateralExitDelay must be non-negative")?,
            dust_limit_sats: wire
                .dust
                .try_into()
                .context("ASP dust must be non-negative")?,
            boarding_descriptor_template: None,
            fees: None,
        })
    }
}

/// Intended Ark chain. Mutinynet remains distinct from public signet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArkNetwork {
    Bitcoin,
    Testnet,
    Signet,
    Regtest,
    Mutinynet,
}

impl ArkNetwork {
    /// Parse a supported chain name from ASP discovery or caller configuration.
    pub fn from_asp_name(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "bitcoin" | "mainnet" => Ok(Self::Bitcoin),
            "testnet" => Ok(Self::Testnet),
            "signet" => Ok(Self::Signet),
            "regtest" => Ok(Self::Regtest),
            "mutinynet" => Ok(Self::Mutinynet),
            _ => anyhow::bail!("unsupported ASP network: {name}"),
        }
    }

    pub fn bitcoin_network(self) -> Network {
        match self {
            Self::Bitcoin => Network::Bitcoin,
            Self::Testnet => Network::Testnet,
            Self::Signet | Self::Mutinynet => Network::Signet,
            Self::Regtest => Network::Regtest,
        }
    }
}

impl ArkAspDiscovery {
    /// Validate ASP policy before preparing any handoff.
    pub fn new(info: ArkAspInfo, vtxo_min_sats: u64, vtxo_max_sats: Option<u64>) -> Result<Self> {
        info.validate()?;
        anyhow::ensure!(
            vtxo_max_sats.is_none_or(|maximum| maximum >= vtxo_min_sats),
            "ASP VTXO maximum is below its advertised minimum"
        );
        Ok(Self {
            info,
            vtxo_min_sats,
            vtxo_max_sats,
        })
    }

    /// Decode an arkd v0.9.16 discovery response.
    pub fn from_arkd_json(body: &[u8]) -> Result<Self> {
        let wire: ArkdInfoResponse =
            serde_json::from_slice(body).context("decoding arkd info JSON")?;
        let vtxo_min_sats = wire
            .vtxo_min_amount
            .map_or(0, |amount| amount.0)
            .try_into()
            .context("ASP vtxoMinAmount must be non-negative")?;
        let vtxo_max_sats = match wire.vtxo_max_amount {
            None | Some(ArkdAmount(-1)) => None,
            Some(ArkdAmount(amount)) => Some(
                amount
                    .try_into()
                    .context("ASP vtxoMaxAmount must be non-negative or -1")?,
            ),
        };
        Self::new(ArkAspInfo::try_from(wire)?, vtxo_min_sats, vtxo_max_sats)
    }
}

pub(crate) fn direct_ark_address(parsed: &crate::bip321::ParsedBip321Uri) -> Result<&str> {
    use crate::bip321::Bip321Instruction;
    if parsed.sp_profile.is_some() || parsed.sp_profile_hash.is_some() {
        bail!("Ark DNS handoffs require a direct DNS instruction");
    }
    let mut address = None;
    for instruction in &parsed.instructions {
        match instruction {
            Bip321Instruction::ArkAddress { address: value } => {
                if address.replace(value).is_some() {
                    bail!("record contains duplicate Ark address");
                }
            }
            Bip321Instruction::Unknown {
                key,
                required: false,
                ..
            } if matches!(key.as_str(), "label" | "message") => {}
            _ => bail!("record contains additional payment instructions"),
        }
    }
    let address = address.ok_or_else(|| anyhow::anyhow!("record has no Ark address"))?;
    Ok(address)
}

pub fn validate_request(request: &HandoffRequest<ArkNetwork>) -> Result<(), HandoffError> {
    if request.rail != HandoffRail::Ark {
        return Err(HandoffError::UnsupportedRail(request.rail));
    }
    crate::validation::validate_amount_sats(request.amount_sats)
        .map_err(HandoffError::InvalidRequest)
}

/// Bind the DNS instruction to the receiver, pinned ASP, network and amount.
pub fn ark_handoff_from_bip353_at(
    resolution: &Bip353Resolution,
    amount_sats: u64,
    network: ArkNetwork,
    pinned_operator: PublicKey,
    discovery: &ArkAspDiscovery,
    now: i64,
) -> Result<String> {
    use crate::bip321::parse_bip321;

    resolution.require_fresh_dnssec_at(now)?;
    crate::validation::validate_amount_sats(amount_sats)?;
    let parsed = parse_bip321(&resolution.bitcoin_uri)?;
    let address = direct_ark_address(&parsed)?;
    if let Some(amount) = &parsed.amount_btc {
        if satspath_handoff::btc_amount(amount).map_err(anyhow::Error::msg)? != amount_sats {
            bail!("published amount does not match request");
        }
    }
    let info = discovery.info();
    let (mainnet, operator, _) =
        satspath_handoff::ark_address(address).map_err(anyhow::Error::msg)?;
    anyhow::ensure!(
        mainnet == (network == ArkNetwork::Bitcoin)
            && operator == pinned_operator.x_only_public_key().0,
        "Ark address does not match the configured ASP"
    );
    if info.pubkey.parse::<PublicKey>()? != pinned_operator {
        bail!("discovered ASP does not match the configured operator key");
    }
    if ArkNetwork::from_asp_name(&info.network)? != network {
        bail!("ASP network does not match the intended handoff network");
    }
    discovery.validate_vtxo_amount(amount_sats)?;
    Ok(format!(
        "bitcoin:?ark={address}&amount={}",
        satspath_handoff::format_btc_amount(amount_sats)
    ))
}

/// Bind authenticated DNS and live ASP discovery to the selected amount and network.
pub fn prepare_ark_dns_handoff_at(
    request: &HandoffRequest<ArkNetwork>,
    resolution: &Bip353Resolution,
    discovery: &ArkAspDiscovery,
    operator_pin: PublicKey,
    now: i64,
) -> Result<PreparedHandoff<ArkNetwork>, HandoffError> {
    validate_request(request)?;
    let name = parse_bip353_name(&request.alias).map_err(HandoffError::InvalidRequest)?;
    let rejected = |reason: String| HandoffError::Rejected(SatsPathError::Bip353(reason));
    if !name
        .dns_name
        .eq_ignore_ascii_case(&resolution.name.dns_name)
    {
        return Err(rejected(
            "DNS resolution does not match the requested alias".into(),
        ));
    }
    let payment_uri = ark_handoff_from_bip353_at(
        resolution,
        request.amount_sats,
        request.network,
        operator_pin,
        discovery,
        now,
    )
    .map_err(|error| rejected(error.to_string()))?;
    let expires_at = resolution
        .expires_at()
        .ok_or_else(|| rejected("DNS expiry unavailable".into()))?;
    Ok(PreparedHandoff {
        alias: name.display,
        amount_sats: request.amount_sats,
        network: request.network,
        rail: HandoffRail::Ark,
        payment_uri,
        proof: HandoffProof::Dnssec {
            dns_name: name.dns_name,
            expires_at,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bech32::ToBase32;
    use bitcoin::secp256k1::{Parity, XOnlyPublicKey};

    // Public fixture from https://docs.arkadeos.com/wallets/getting-started/addresses
    const MAINNET_ARK_ADDRESS: &str = "ark1qzpq904am6clw3pgqwyh4p02708fy4xs0hcpwt7rwfdttuxsjameetl3ujgrw8089sl27rtp79aqcl0xspkahwnm4teg5lmhe47pxulw9m6rn8";
    // Public compressed secp256k1 fixture point (reused from satspath-router Ark tests).
    const OTHER_OPERATOR_PUBKEY: &str =
        "03c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    const NOW: i64 = 1_700_000_000;

    fn mainnet_keys() -> (PublicKey, XOnlyPublicKey) {
        let (mainnet, operator, output) =
            satspath_handoff::ark_address(MAINNET_ARK_ADDRESS).unwrap();
        assert!(mainnet);
        (operator.public_key(Parity::Even), output)
    }

    fn encode_ark_address(hrp: &str, operator: PublicKey, output: XOnlyPublicKey) -> String {
        let mut bytes = Vec::with_capacity(65);
        bytes.push(0);
        bytes.extend_from_slice(&operator.x_only_public_key().0.serialize());
        bytes.extend_from_slice(&output.serialize());
        bech32::encode(hrp, bytes.to_base32(), bech32::Variant::Bech32m).unwrap()
    }

    fn discovery(
        network: &str,
        operator: PublicKey,
        vtxo_min_sats: u64,
        vtxo_max_sats: Option<u64>,
    ) -> ArkAspDiscovery {
        ArkAspDiscovery::new(
            ArkAspInfo {
                pubkey: operator.to_string(),
                network: network.into(),
                round_interval_secs: None,
                vtxo_tree_expiry: None,
                unilateral_exit_delay: 512,
                dust_limit_sats: 330,
                boarding_descriptor_template: None,
                fees: None,
            },
            vtxo_min_sats,
            vtxo_max_sats,
        )
        .unwrap()
    }

    fn request(alias: &str, amount_sats: u64, network: ArkNetwork) -> HandoffRequest<ArkNetwork> {
        HandoffRequest {
            alias: alias.into(),
            amount_sats,
            network,
            rail: HandoffRail::Ark,
        }
    }

    fn resolution(alias: &str, bitcoin_uri: String) -> Bip353Resolution {
        Bip353Resolution {
            name: parse_bip353_name(alias).unwrap(),
            bitcoin_uri,
            dnssec_validated: true,
            ttl_seconds: Some(300),
            resolved_at: NOW,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn validate_request_accepts_bitcoin_and_test_networks_and_checks_rail_and_amount() {
        for network in [
            ArkNetwork::Bitcoin,
            ArkNetwork::Testnet,
            ArkNetwork::Signet,
            ArkNetwork::Regtest,
            ArkNetwork::Mutinynet,
        ] {
            assert!(
                validate_request(&request("alice@example.com", 1_000, network)).is_ok(),
                "{network:?}"
            );
        }

        for rail in [
            HandoffRail::Onchain,
            HandoffRail::SilentPayment,
            HandoffRail::Lightning,
            HandoffRail::Bolt12,
        ] {
            let req = HandoffRequest {
                rail,
                ..request("alice@example.com", 1_000, ArkNetwork::Bitcoin)
            };
            assert!(matches!(
                validate_request(&req),
                Err(HandoffError::UnsupportedRail(actual)) if actual == rail
            ));
        }

        for amount in [0, crate::validation::MAX_PREVIEW_AMOUNT_SATS + 1] {
            assert!(matches!(
                validate_request(&request("alice@example.com", amount, ArkNetwork::Bitcoin)),
                Err(HandoffError::InvalidRequest(_))
            ));
        }
    }

    #[tokio::test]
    async fn daemon_split_record_to_ark_handoff() {
        use crate::hosted_alias::{discover_with, prepare_ark, MainnetRecord};
        let alias = "alice@satspath.com";
        let record = discover_with(
            alias,
            1000,
            MainnetRecord::Ark,
            |q| {
                std::future::ready(if q == alias {
                    Err(SatsPathError::AliasNotFound(q))
                } else {
                    Ok(resolution(
                        &q,
                        format!("bitcoin:?ark={MAINNET_ARK_ADDRESS}"),
                    ))
                })
            },
            || NOW,
        )
        .await
        .unwrap();
        let (pin, _) = mainnet_keys();
        let asp = discovery("bitcoin", pin, 1000, Some(2000));
        let out = prepare_ark(alias, 1000, &record, &asp, pin, NOW).unwrap();
        assert_eq!(out.alias, "₿alice@satspath.com");
        assert_eq!(
            out.payment_uri,
            format!("bitcoin:?ark={MAINNET_ARK_ADDRESS}&amount=0.00001000")
        );
        assert!(prepare_ark("bob@satspath.com", 1000, &record, &asp, pin, NOW).is_err());
        assert!(prepare_ark(alias, 999, &record, &asp, pin, NOW).is_err());
    }

    #[test]
    fn hosted_ark_preserves_mixed_case_dns_proof() {
        use crate::hosted_alias::prepare_ark;
        let (operator, _) = mainnet_keys();
        let asp = discovery("bitcoin", operator, 330, None);
        for (alias, subject) in [
            ("alice@example.org", "Alice@EXAMPLE.ORG"),
            ("alice@daemon.satspath.com", "Alice@Daemon.ARK.satspath.com"),
        ] {
            let res = resolution(subject, format!("bitcoin:?ark={MAINNET_ARK_ADDRESS}"));
            let out = prepare_ark(alias, 1000, &res, &asp, operator, NOW).unwrap();
            assert_eq!(
                out.proof,
                HandoffProof::Dnssec {
                    dns_name: res.name.dns_name.clone(),
                    expires_at: NOW + 300,
                }
            );
            assert!(prepare_ark("bob@example.org", 1000, &res, &asp, operator, NOW).is_err());
        }
    }

    #[test]
    fn prepare_mainnet_ark_dns_handoff_accepts_bitcoin_and_mainnet_asp_names() {
        let (operator, _) = mainnet_keys();
        let req = request("alice@example.com", 1_000, ArkNetwork::Bitcoin);
        let res = resolution(
            "alice@example.com",
            format!(
                "bitcoin:?ark={MAINNET_ARK_ADDRESS}&amount=0.00001000&label=Coffee&message=Thanks"
            ),
        );
        let expected_uri = format!("bitcoin:?ark={MAINNET_ARK_ADDRESS}&amount=0.00001000");

        for asp_network in ["bitcoin", "mainnet"] {
            let asp = discovery(asp_network, operator, 1_000, Some(2_000));
            let prepared =
                prepare_ark_dns_handoff_at(&req, &res, &asp, operator, NOW + 299).unwrap();
            assert_eq!(prepared.alias, "₿alice@example.com");
            assert_eq!(prepared.amount_sats, 1_000);
            assert_eq!(prepared.network, ArkNetwork::Bitcoin);
            assert_eq!(prepared.rail, HandoffRail::Ark);
            assert_eq!(prepared.payment_uri, expected_uri);
            assert_eq!(
                prepared.proof,
                HandoffProof::Dnssec {
                    dns_name: "alice.user._bitcoin-payment.example.com".into(),
                    expires_at: NOW + 300,
                }
            );
            assert_eq!(
                serde_json::to_value(&prepared).unwrap()["network"],
                "bitcoin"
            );
        }

        let amountless_res = resolution(
            "alice@example.com",
            format!("bitcoin:?ark={MAINNET_ARK_ADDRESS}"),
        );
        let amountless_req = request("Alice@EXAMPLE.COM", 2_000, ArkNetwork::Bitcoin);
        let asp = discovery("bitcoin", operator, 1_000, Some(2_000));
        let prepared =
            prepare_ark_dns_handoff_at(&amountless_req, &amountless_res, &asp, operator, NOW)
                .unwrap();
        assert_eq!(prepared.alias, "₿Alice@EXAMPLE.COM");
        assert_eq!(
            prepared.payment_uri,
            format!("bitcoin:?ark={MAINNET_ARK_ADDRESS}&amount=0.00002000")
        );
    }

    #[test]
    fn prepare_mainnet_ark_dns_handoff_enforces_dnssec_name_pin_network_and_vtxo_limits() {
        let (operator, output) = mainnet_keys();
        let other_operator: PublicKey = OTHER_OPERATOR_PUBKEY.parse().unwrap();
        let req = request("alice@example.com", 1_000, ArkNetwork::Bitcoin);
        let res = resolution(
            "alice@example.com",
            format!("bitcoin:?ark={MAINNET_ARK_ADDRESS}&amount=0.00001000"),
        );
        let asp = discovery("bitcoin", operator, 1_000, Some(2_000));

        // DNSSEC freshness and validation
        assert!(prepare_ark_dns_handoff_at(&req, &res, &asp, operator, NOW - 1).is_err());
        assert!(prepare_ark_dns_handoff_at(&req, &res, &asp, operator, NOW + 300).is_err());
        let mut unsigned = res.clone();
        unsigned.dnssec_validated = false;
        assert!(matches!(
            prepare_ark_dns_handoff_at(&req, &unsigned, &asp, operator, NOW),
            Err(HandoffError::Rejected(_))
        ));
        let mut no_ttl = res.clone();
        no_ttl.ttl_seconds = None;
        assert!(prepare_ark_dns_handoff_at(&req, &no_ttl, &asp, operator, NOW).is_err());

        // Alias binding and published amount binding
        let wrong_alias = request("bob@example.com", 1_000, ArkNetwork::Bitcoin);
        assert!(prepare_ark_dns_handoff_at(&wrong_alias, &res, &asp, operator, NOW).is_err());
        let wrong_amount = request("alice@example.com", 1_001, ArkNetwork::Bitcoin);
        assert!(prepare_ark_dns_handoff_at(&wrong_amount, &res, &asp, operator, NOW).is_err());

        // Operator pin and discovered ASP key checks
        let other_asp = discovery("bitcoin", other_operator, 1_000, Some(2_000));
        assert!(prepare_ark_dns_handoff_at(&req, &res, &other_asp, other_operator, NOW).is_err());
        assert!(prepare_ark_dns_handoff_at(&req, &res, &other_asp, operator, NOW).is_err());

        // Address and ASP network checks
        let tark_address = encode_ark_address("tark", operator, output);
        let tark_res = resolution(
            "alice@example.com",
            format!("bitcoin:?ark={tark_address}&amount=0.00001000"),
        );
        assert!(prepare_ark_dns_handoff_at(&req, &tark_res, &asp, operator, NOW).is_err());
        for wrong_network in ["signet", "mutinynet", "testnet", "regtest"] {
            let wrong_asp = discovery(wrong_network, operator, 1_000, Some(2_000));
            assert!(
                prepare_ark_dns_handoff_at(&req, &res, &wrong_asp, operator, NOW).is_err(),
                "{wrong_network}"
            );
        }

        // VTXO minimum, maximum, and ASP dust limits
        let amountless = resolution(
            "alice@example.com",
            format!("bitcoin:?ark={MAINNET_ARK_ADDRESS}"),
        );
        for amount in [999, 2_001] {
            let out_of_range = request("alice@example.com", amount, ArkNetwork::Bitcoin);
            assert!(
                prepare_ark_dns_handoff_at(&out_of_range, &amountless, &asp, operator, NOW)
                    .is_err(),
                "{amount}"
            );
        }
        let low_min_asp = discovery("bitcoin", operator, 100, Some(2_000));
        let below_dust = request("alice@example.com", 329, ArkNetwork::Bitcoin);
        assert!(
            prepare_ark_dns_handoff_at(&below_dust, &amountless, &low_min_asp, operator, NOW)
                .is_err()
        );
    }

    #[test]
    fn prepare_mainnet_ark_dns_handoff_rejects_ambiguous_or_duplicate_instructions() {
        let (operator, _) = mainnet_keys();
        let req = request("alice@example.com", 1_000, ArkNetwork::Bitcoin);
        let asp = discovery("bitcoin", operator, 1_000, Some(2_000));
        let base = format!("bitcoin:?ark={MAINNET_ARK_ADDRESS}");

        for uri in [
            format!("{base}&ark={MAINNET_ARK_ADDRESS}"),
            format!("{base}&ARK={MAINNET_ARK_ADDRESS}"),
            format!("{base}&%61rk={MAINNET_ARK_ADDRESS}"),
            format!("{base}&amount=0.00001000&amount=0.00001000"),
            format!("{base}&amount=0.00001000&Amount=0.00001000"),
            format!("{base}&amount=0.00001000&%61mount=0.00001000"),
            format!("bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq?ark={MAINNET_ARK_ADDRESS}"),
            format!("{base}&lno=lno1example"),
            format!("{base}&lightning=lnbc1example"),
            format!("{base}&sp=sp1example"),
            format!("{base}&payjoin=https%3A%2F%2Fexample.com"),
            format!("{base}&sp-profile-version=1"),
            format!("{base}&req-future=1"),
            format!("{base}&REQ%2Dfuture=1"),
            format!("{base}&sp-profile=https%3A%2F%2Fexample.com%2Fprofile"),
            format!("{base}&sp-profile-hash=abc123"),
            "bitcoin:?amount=0.00001000".into(),
            format!("{base}#extra"),
        ] {
            let res = resolution("alice@example.com", uri.clone());
            assert!(
                prepare_ark_dns_handoff_at(&req, &res, &asp, operator, NOW).is_err(),
                "accepted ambiguous URI: {uri}"
            );
        }
    }

    #[test]
    fn test_networks_remain_distinct_from_bitcoin_and_each_other() {
        let (operator, output) = mainnet_keys();
        let tark_address = encode_ark_address("tark", operator, output);
        let tark_res = resolution(
            "alice@example.com",
            format!("bitcoin:?ark={tark_address}&amount=0.00001000"),
        );
        let mainnet_res = resolution(
            "alice@example.com",
            format!("bitcoin:?ark={MAINNET_ARK_ADDRESS}&amount=0.00001000"),
        );
        let all_asp_networks = ["bitcoin", "testnet", "signet", "regtest", "mutinynet"];

        for (network, asp_name) in [
            (ArkNetwork::Testnet, "testnet"),
            (ArkNetwork::Signet, "signet"),
            (ArkNetwork::Regtest, "regtest"),
            (ArkNetwork::Mutinynet, "mutinynet"),
        ] {
            let req = request("alice@example.com", 1_000, network);
            let matching_asp = discovery(asp_name, operator, 1_000, Some(2_000));
            let prepared =
                prepare_ark_dns_handoff_at(&req, &tark_res, &matching_asp, operator, NOW).unwrap();
            assert_eq!(prepared.network, network);
            assert_eq!(
                serde_json::to_value(&prepared).unwrap()["network"],
                asp_name
            );
            assert!(
                prepare_ark_dns_handoff_at(&req, &mainnet_res, &matching_asp, operator, NOW)
                    .is_err(),
                "{network:?} accepted mainnet Ark address"
            );

            for other_asp_name in all_asp_networks {
                if other_asp_name == asp_name {
                    continue;
                }
                let other_asp = discovery(other_asp_name, operator, 1_000, Some(2_000));
                assert!(
                    prepare_ark_dns_handoff_at(&req, &tark_res, &other_asp, operator, NOW).is_err(),
                    "{network:?} accepted ASP network {other_asp_name}"
                );
            }
        }
    }
}
