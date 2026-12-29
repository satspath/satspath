use super::{
    invalid, managed, record_alias, same_subject, verify_profile_commitment, HostedRecord,
};
use crate::{
    parse_bip353_name,
    sdk_ark::{prepare_ark_dns_handoff_at, ArkAspDiscovery, ArkNetwork},
    sdk_handoff::{
        prepare_bip353_handoff_at, HandoffError, HandoffProof, HandoffRail, HandoffRequest,
        PreparedHandoff,
    },
    Bip353Resolution, PaymentMethod, Result, SignedPaymentProfile,
};
use bitcoin::{
    secp256k1::{ecdsa::Signature, Message, PublicKey, Secp256k1},
    Network,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

fn bound_alias(alias: &str, record: &Bip353Resolution, onchain: bool) -> Result<String> {
    let name = parse_bip353_name(&alias.to_ascii_lowercase())?;
    let mut expected = name.clone();
    if managed(&name.user, &name.domain) && (onchain || !same_subject(&record.name, &name)) {
        let kind = if onchain {
            HostedRecord::Onchain
        } else {
            HostedRecord::Ark
        };
        expected = parse_bip353_name(&record_alias(&name.display, kind)?)?;
    }
    if !same_subject(&record.name, &expected) {
        return Err(invalid());
    }
    Ok(name.display)
}

/// Validate the proven name before restoring the receipt alias.
pub fn prepare_onchain(
    alias: &str,
    sats: u64,
    record: &Bip353Resolution,
    now: i64,
) -> std::result::Result<PreparedHandoff, HandoffError> {
    let logical = bound_alias(alias, record, true).map_err(HandoffError::Rejected)?;
    let mut out = prepare_bip353_handoff_at(
        &HandoffRequest {
            alias: record.name.display.clone(),
            amount_sats: sats,
            network: Network::Bitcoin,
            rail: HandoffRail::Onchain,
        },
        record,
        now,
    )?;
    out.alias = logical;
    Ok(out)
}

pub fn prepare_ark(
    alias: &str,
    sats: u64,
    record: &Bip353Resolution,
    asp: &ArkAspDiscovery,
    pin: PublicKey,
    now: i64,
) -> std::result::Result<PreparedHandoff<ArkNetwork>, HandoffError> {
    let logical = bound_alias(alias, record, false).map_err(HandoffError::Rejected)?;
    let mut out = prepare_ark_dns_handoff_at(
        &HandoffRequest {
            alias: record.name.display.clone(),
            amount_sats: sats,
            network: ArkNetwork::Bitcoin,
            rail: HandoffRail::Ark,
        },
        record,
        asp,
        pin,
        now,
    )?;
    out.alias = logical;
    Ok(out)
}

pub const INVOICE_ENDPOINT: &str = "https://daemon.satspath.com/api/aliases/invoice";

/// Serialize only the four public fields after explicit invoice consent.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InvoiceRequest {
    alias: String,
    profile_hash: String,
    amount_sats: u64,
    challenge: String,
    #[serde(skip)]
    identity: PublicKey,
    #[serde(skip)]
    started: i64,
    #[serde(skip)]
    expiry: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InvoiceResponse {
    invoice: String,
    receiver_pin: String,
    expires_at: i64,
    signature: String,
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

pub fn request_invoice(
    alias: &str,
    sats: u64,
    record: &Bip353Resolution,
    signed: &SignedPaymentProfile,
    consent: bool,
    now: i64,
) -> Result<InvoiceRequest> {
    let name = parse_bip353_name(alias)?;
    let p = &signed.profile;
    let expiry = record.expires_at().ok_or_else(invalid)?;
    if !consent
        || now < 1
        || !managed(&name.user, &name.domain)
        || matches!(name.user.as_str(), "mutinynet-ark" | "signet-onchain")
        || alias != p.alias
        || alias != alias.to_ascii_lowercase()
        || !verify_profile_commitment(alias, record, signed, now)?
        || expiry - now < 60
        || p.updated_at < 1
        || p.updated_at > now.saturating_add(60)
        || p.sequence.unwrap_or_default() == 0
        || !p.nonce.as_ref().is_some_and(|s| lower_hex(s, 32))
        || p.pqc_required
        || signed.hybrid_signature.is_some()
        || serde_json::to_value(p)
            .map_err(|_| invalid())?
            .as_object()
            .is_none_or(|o| o.len() != 8)
    {
        return Err(invalid());
    }
    record.authenticated_uri_for_amount(sats, now)?;
    let [PaymentMethod::Lightning {
        label,
        lightning_address: Some(address),
        lnurl: None,
        bolt12: None,
        receiver_pubkey: None,
    }] = p.methods.as_slice()
    else {
        return Err(invalid());
    };
    let blink = address.strip_suffix("@blink.sv").is_some_and(|user| {
        (1..=64).contains(&user.len())
            && !matches!(user, "." | "..")
            && user
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._+-".contains(&b))
    });
    if !(label == "Arkade LNURL v1" && address == alias || label == "Blink LNURL v1" && blink) {
        return Err(invalid());
    }
    let identity: PublicKey = p.identity_pubkey.parse().map_err(|_| invalid())?;
    if identity.to_string() != p.identity_pubkey {
        return Err(invalid());
    }
    Ok(InvoiceRequest {
        alias: alias.into(),
        profile_hash: hex::encode(Sha256::digest(crate::crypto::canonical_profile_bytes(p)?)),
        amount_sats: sats,
        challenge: hex::encode(rand::random::<[u8; 32]>()),
        identity,
        started: now,
        expiry,
    })
}

impl InvoiceRequest {
    /// Consume this challenge and verify the daemon signature and independent BOLT11 terms.
    pub fn finish(self, response: InvoiceResponse, now: i64) -> Result<PreparedHandoff> {
        let InvoiceResponse {
            invoice,
            receiver_pin,
            expires_at,
            signature,
        } = response;
        if now < self.started
            || self.expiry - now < 60
            || !(60..=120).contains(&expires_at.saturating_sub(now))
            || !lower_hex(&signature, 128)
            || invoice.len() > 4096
        {
            return Err(invalid());
        }
        let receiver: PublicKey = receiver_pin.parse().map_err(|_| invalid())?;
        let end = satspath_handoff::bolt11_bound(
            &invoice,
            self.amount_sats,
            Network::Bitcoin,
            now as u64,
            receiver,
        )
        .map_err(|_| invalid())?;
        if receiver.to_string() != receiver_pin
            || end < expires_at as u64
            || invoice
                .parse::<lightning_invoice::Bolt11Invoice>()
                .map_err(|_| invalid())?
                .duration_since_epoch()
                .as_secs()
                > now as u64 + 60
        {
            return Err(invalid());
        }
        let payload = serde_json::to_vec(&(
            "SatsPath/daemon.satspath.com/mainnet/hosted-invoice/v1",
            &self.alias,
            &self.profile_hash,
            self.amount_sats,
            &self.challenge,
            &invoice,
            receiver_pin,
            expires_at,
        ))
        .map_err(|_| invalid())?;
        let sig = Signature::from_compact(&hex::decode(signature).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        Secp256k1::verification_only()
            .verify_ecdsa(
                &Message::from_digest(Sha256::digest(payload).into()),
                &sig,
                &self.identity,
            )
            .map_err(|_| invalid())?;
        Ok(PreparedHandoff {
            alias: self.alias,
            amount_sats: self.amount_sats,
            network: Network::Bitcoin,
            rail: HandoffRail::Lightning,
            payment_uri: invoice,
            proof: HandoffProof::SignedProfile {
                identity_pubkey: self.identity.to_string(),
                expires_at: Some(self.expiry.min(expires_at)),
            },
        })
    }
}
