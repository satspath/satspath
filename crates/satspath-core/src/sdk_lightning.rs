//! Portable verification of a pinned Lightning Address and its invoice.

use crate::{
    ownership::{MethodVerification, OwnershipProof, ProofType, VerificationStatus},
    sdk_handoff::{
        validate_pinned_profile_at, HandoffError, HandoffProof, HandoffRail, HandoffRequest,
        PreparedHandoff,
    },
    PaymentMethod, SatsPathError, SignedPaymentProfile,
};
use bitcoin::{secp256k1::PublicKey, Network};

fn proof_error(reason: &str) -> SatsPathError {
    SatsPathError::OwnershipProofInvalid(reason.into())
}

fn lightning_address(method: &PaymentMethod) -> crate::Result<&str> {
    let PaymentMethod::Lightning {
        lightning_address: Some(address),
        ..
    } = method
    else {
        return Err(proof_error("Lightning Address required"));
    };
    crate::validation::validate_lightning_address(address)?;
    Ok(address.trim())
}

/// The dedicated public proof endpoint for this receiver.
pub fn lightning_ownership_url(method: &PaymentMethod) -> crate::Result<String> {
    let (user, domain) = lightning_address(method)?
        .split_once('@')
        .expect("validated address");
    if matches!(user, "." | "..") {
        return Err(proof_error("invalid Lightning proof path"));
    }
    Ok(format!(
        "https://{}/.well-known/satspath/lightning/{user}",
        domain.to_ascii_lowercase()
    ))
}

/// The exact receiver-bound body served by the proof endpoint.
pub fn lightning_ownership_body(
    method: &PaymentMethod,
    identity_pubkey: &str,
    nonce: &str,
) -> crate::Result<String> {
    let PaymentMethod::Lightning {
        receiver_pubkey: Some(receiver),
        ..
    } = method
    else {
        return Err(proof_error("Lightning receiver public key required"));
    };
    crate::validation::validate_compressed_pubkey(receiver)?;
    let address = lightning_address(method)?;
    if nonce.len() != 32 || !nonce.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(proof_error("Lightning proof nonce must be 16 bytes in hex"));
    }
    Ok(format!(
        "SatsPath Lightning Ownership v1\nidentity={identity_pubkey}\nmethod={}\nlightning_address={address}\nreceiver_pubkey={receiver}\nnonce={nonce}\n",
        method.ownership_descriptor()
    ))
}

pub struct LightningHandoffTerms<'a> {
    request: &'a HandoffRequest,
    alias: String,
    identity: &'a str,
    receiver: PublicKey,
    method: &'a PaymentMethod,
    verification: &'a MethodVerification,
    url: &'a str,
    nonce: &'a str,
    validity: Option<i64>,
}

/// Identify the unique pinned Lightning method and the proof to fetch.
pub fn lightning_handoff_terms_at<'a>(
    request: &'a HandoffRequest,
    signed: &'a SignedPaymentProfile,
    identity_pin: &str,
    receiver_pin: &str,
    now: i64,
) -> Result<LightningHandoffTerms<'a>, HandoffError> {
    if request.rail != HandoffRail::Lightning {
        return Err(HandoffError::UnsupportedRail(request.rail));
    }
    let alias = validate_pinned_profile_at(request, signed, identity_pin, now)?;
    if !matches!(
        request.network,
        Network::Bitcoin | Network::Testnet | Network::Signet | Network::Regtest
    ) {
        return Err(HandoffError::InvalidRequest(
            SatsPathError::InvalidPaymentPointer("unsupported BOLT11 network".into()),
        ));
    }
    crate::validation::validate_compressed_pubkey(receiver_pin)
        .map_err(HandoffError::InvalidRequest)?;
    let receiver = receiver_pin.parse::<PublicKey>().map_err(|error| {
        HandoffError::InvalidRequest(SatsPathError::InvalidPublicKey(error.to_string()))
    })?;
    let profile = &signed.profile;
    let mut methods = profile.methods.iter().filter(|method| matches!(
        method, PaymentMethod::Lightning {
            lightning_address: Some(_), receiver_pubkey: Some(key), lnurl: None, bolt12: None, ..
        } if key.parse::<PublicKey>().ok() == Some(receiver)
    ));
    let method = methods
        .next()
        .filter(|_| methods.next().is_none())
        .ok_or_else(|| {
            HandoffError::Rejected(SatsPathError::InvalidPaymentPointer(
                "profile must have exactly one Lightning Address for the receiver pin".into(),
            ))
        })?;
    let descriptor = method.ownership_descriptor();
    let mut proofs = profile
        .method_verifications
        .iter()
        .filter(|proof| proof.method_descriptor == descriptor);
    let invalid_proof = || {
        HandoffError::Rejected(proof_error(
            "Lightning requires one current receiver-bound proof",
        ))
    };
    let verification = proofs
        .next()
        .filter(|_| proofs.next().is_none())
        .ok_or_else(invalid_proof)?;
    let VerificationStatus::Verified {
        proof_type: ProofType::LightningAddressChallenge,
        verified_at,
        expires_at,
        proof: OwnershipProof::WellKnownChallenge { url, nonce, .. },
    } = &verification.status
    else {
        return Err(invalid_proof());
    };
    if *verified_at > now || !lightning_ownership_url(method).is_ok_and(|expected| expected == *url)
    {
        return Err(invalid_proof());
    }
    let terms = LightningHandoffTerms {
        request,
        alias,
        identity: &profile.identity_pubkey,
        receiver,
        method,
        verification,
        url,
        nonce,
        validity: profile.expires_at.into_iter().chain(*expires_at).min(),
    };
    terms.check_freshness(now)?;
    Ok(terms)
}

impl<'a> LightningHandoffTerms<'a> {
    pub fn ownership_url(&self) -> &str {
        self.url
    }

    fn check_freshness(&self, now: i64) -> Result<(), HandoffError> {
        if self.validity.is_some_and(|expiry| now >= expiry) {
            return Err(HandoffError::Rejected(SatsPathError::OwnershipProofExpired));
        }
        Ok(())
    }

    pub fn verify_ownership_at(
        self,
        body: &str,
        now: i64,
    ) -> Result<VerifiedLightning<'a>, HandoffError> {
        self.check_freshness(now)?;
        if !lightning_ownership_body(self.method, self.identity, self.nonce)
            .is_ok_and(|expected| expected == body)
        {
            return Err(HandoffError::Rejected(proof_error(
                "Lightning ownership body does not match the pinned receiver",
            )));
        }
        crate::verify_method_verification(
            self.method,
            self.identity,
            self.verification,
            now,
            Some(body),
        )
        .map_err(HandoffError::Rejected)?;
        Ok(VerifiedLightning(self))
    }
}

pub struct VerifiedLightning<'a>(LightningHandoffTerms<'a>);

impl VerifiedLightning<'_> {
    pub fn method(&self) -> &PaymentMethod {
        self.0.method
    }

    pub fn metadata_url(&self) -> crate::Result<String> {
        let address = lightning_address(self.0.method)?;
        let (user, domain) = address.split_once('@').expect("validated address");
        Ok(format!("https://{domain}/.well-known/lnurlp/{user}"))
    }

    pub fn finish_at(self, payload: String, now: i64) -> Result<PreparedHandoff, HandoffError> {
        let terms = self.0;
        terms.check_freshness(now)?;
        let rejected =
            |reason: String| HandoffError::Rejected(SatsPathError::InvalidPaymentPointer(reason));
        let expires = satspath_handoff::bolt11_bound(
            &payload,
            terms.request.amount_sats,
            terms.request.network,
            now.max(0) as u64,
            terms.receiver,
        )
        .map_err(rejected)?;
        let expires =
            i64::try_from(expires).map_err(|_| rejected("invalid invoice expiry".into()))?;
        Ok(PreparedHandoff {
            alias: terms.alias,
            amount_sats: terms.request.amount_sats,
            network: terms.request.network,
            rail: HandoffRail::Lightning,
            payment_uri: payload,
            proof: HandoffProof::SignedProfile {
                identity_pubkey: terms.identity.to_owned(),
                expires_at: Some(terms.validity.map_or(expires, |bound| bound.min(expires))),
            },
        })
    }
}
