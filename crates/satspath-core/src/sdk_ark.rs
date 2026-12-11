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

pub fn validate_request(request: &HandoffRequest<ArkNetwork>) -> Result<(), HandoffError> {
    if request.rail != HandoffRail::Ark {
        return Err(HandoffError::UnsupportedRail(request.rail));
    }
    if request.network == ArkNetwork::Bitcoin {
        return Err(HandoffError::InvalidRequest(
            SatsPathError::InvalidPaymentPointer(
                "Ark DNS handoffs require a supported test network".into(),
            ),
        ));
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
    use crate::bip321::{parse_bip321, Bip321Instruction};

    resolution.require_fresh_dnssec_at(now)?;
    crate::validation::validate_amount_sats(amount_sats)?;
    let parsed = parse_bip321(&resolution.bitcoin_uri)?;
    let mut address = None;
    for instruction in &parsed.instructions {
        match instruction {
            Bip321Instruction::ArkAddress { address: value } => address = Some(value),
            Bip321Instruction::Unknown {
                key,
                required: false,
                ..
            } if matches!(key.as_str(), "label" | "message") => {}
            _ => bail!("record contains additional payment instructions"),
        }
    }
    let address = address.ok_or_else(|| anyhow::anyhow!("record has no Ark address"))?;
    if let Some(amount) = parsed.amount_btc {
        if satspath_handoff::btc_amount(&amount).map_err(anyhow::Error::msg)? != amount_sats {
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
