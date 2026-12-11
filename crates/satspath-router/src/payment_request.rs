//! A portable link addressed to the payer's local SatsPath dashboard.

use anyhow::{ensure, Context, Result};
use satspath_core::{bip353::parse_bip353_name, validation::validate_amount_sats};
use serde::{Deserialize, Serialize};

const DASHBOARD_URL: &str = "http://127.0.0.1:9737/";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentRequest {
    pub recipient: String,
    pub amount_sats: u64,
    pub network: String,
}

pub fn canonical_network(network: &str) -> Result<&str> {
    match network {
        "bitcoin" | "mainnet" => Ok("mainnet"),
        "testnet" | "devnet" => Ok("testnet"),
        "signet" | "regtest" | "mutinynet" => Ok(network),
        _ => anyhow::bail!("Unsupported payment request network"),
    }
}

impl PaymentRequest {
    pub fn validate(&self) -> Result<()> {
        validate_amount_sats(self.amount_sats)?;
        let name = parse_bip353_name(&self.recipient)?;
        ensure!(
            self.recipient == format!("{}@{}", name.user, name.domain),
            "Use a BIP-353 alias in user@domain form"
        );
        ensure!(
            self.network == canonical_network(&self.network)?,
            "Use the canonical payment request network name"
        );
        Ok(())
    }

    pub fn require_network(&self, daemon_network: &str) -> Result<()> {
        self.validate()?;
        ensure!(
            self.network == canonical_network(daemon_network)?,
            "Request is for {}, but this SatsPath node uses {}",
            self.network,
            daemon_network
        );
        Ok(())
    }

    pub fn link(&self) -> Result<String> {
        self.validate()?;
        let fragment = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("satspath-request", "1")
            .append_pair("recipient", &self.recipient)
            .append_pair("sats", &self.amount_sats.to_string())
            .append_pair("network", &self.network)
            .finish();
        Ok(format!("{DASHBOARD_URL}#{fragment}"))
    }

    pub fn from_link(link: &str) -> Result<Self> {
        let fragment = link
            .strip_prefix(DASHBOARD_URL)
            .and_then(|rest| rest.strip_prefix('#'))
            .context("Invalid SatsPath dashboard URL")?;
        let mut amount = None;
        let mut recipient = None;
        let mut network = None;
        let mut version = None;
        for (key, value) in url::form_urlencoded::parse(fragment.as_bytes()) {
            let slot = match key.as_ref() {
                "satspath-request" => &mut version,
                "recipient" => &mut recipient,
                "sats" => &mut amount,
                "network" => &mut network,
                _ => anyhow::bail!("Unexpected payment request field"),
            };
            ensure!(
                slot.replace(value.into_owned()).is_none(),
                "Duplicate payment request field"
            );
        }
        ensure!(
            version.as_deref() == Some("1"),
            "Unsupported payment request version"
        );
        let amount = amount.context("Missing payment request amount")?;
        ensure!(
            amount.bytes().all(|b| b.is_ascii_digit()),
            "Invalid payment request amount"
        );
        let request = Self {
            recipient: recipient.context("Missing payment request recipient")?,
            amount_sats: amount.parse()?,
            network: network.context("Missing payment request network")?,
        };
        request.validate()?;
        Ok(request)
    }
}
