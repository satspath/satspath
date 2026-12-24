//! Opt-in discovery for the daemon wallet's mainnet record layout.
//! The returned name is the proven DNS identity, never a rewritten receipt alias.
mod handoffs;
use crate::{
    bip321::{parse_bip321, Bip321Instruction},
    parse_bip353_name, Bip353Resolution, Result, SatsPathError,
};
pub use handoffs::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MainnetRecord {
    Ark,
    LightningProfile,
    Onchain,
}

fn managed(user: &str, domain: &str) -> bool {
    (match domain {
        "satspath.com" => !matches!(user, "chello" | "signet-onchain" | "mutinynet-ark"),
        "daemon.satspath.com" => user != "chello",
        _ => false,
    }) && !user.contains('_')
}

fn invalid() -> SatsPathError {
    SatsPathError::Bip353("unexpected alias record".into())
}

/// Use a trusted DNSSEC lookup. This only discovers evidence. The caller must
/// still validate the handoff or verify the signed profile for the original alias.
pub async fn discover_with<F, Fut>(
    alias: &str,
    amount_sats: u64,
    rail: MainnetRecord,
    mut lookup: F,
    now: impl Fn() -> i64,
) -> Result<Bip353Resolution>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<Bip353Resolution>>,
{
    crate::validation::validate_amount_sats(amount_sats)?;
    let name = parse_bip353_name(alias)?;
    let user = name.user.to_ascii_lowercase();
    let domain = name.domain.to_ascii_lowercase();
    let hosted = managed(&user, &domain);
    let mut query = if hosted && rail == MainnetRecord::Onchain {
        format!("{user}@btc.{domain}")
    } else {
        format!("{user}@{domain}")
    };
    let mut can_split = hosted && rail != MainnetRecord::Onchain;
    let mut primary_error = None;
    loop {
        let result = lookup(query.clone()).await;
        if let Ok(record) = result {
            if record.name != parse_bip353_name(&query)? {
                return Err(invalid());
            }
            record.require_fresh_dnssec_at(now())?;
            let uri = parse_bip321(&record.bitcoin_uri)?;
            let owner_payment = uri.address.is_some()
                || uri
                    .instructions
                    .iter()
                    .any(|i| matches!(i, Bip321Instruction::Bolt12Offer { .. }));
            if !can_split || !owner_payment {
                record.authenticated_uri_for_amount(amount_sats, now())?;
                let valid = match rail {
                    MainnetRecord::Onchain => {
                        record.onchain_address_at(amount_sats, bitcoin::Network::Bitcoin, now())?;
                        true
                    }
                    MainnetRecord::Ark => crate::sdk_ark::direct_ark_address(&uri).is_ok(),
                    MainnetRecord::LightningProfile => {
                        uri.sp_profile.as_ref().is_none_or(|url| {
                            let base = format!(
                                "https://{}/.well-known/satspath/{user}",
                                record.name.domain
                            );
                            url == &base || url == &format!("{base}.json")
                        }) && uri.sp_profile_hash.as_ref().is_some_and(|hash| {
                            hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
                        })
                    }
                };
                return if valid { Ok(record) } else { Err(invalid()) };
            }
        } else if let Err(error) = result {
            if !can_split {
                return Err(primary_error.unwrap_or(error));
            }
            primary_error = Some(error);
        }
        can_split = false;
        query = format!("{user}@ark.{domain}");
    }
}

#[cfg(feature = "std")]
pub async fn discover(
    alias: &str,
    amount_sats: u64,
    rail: MainnetRecord,
) -> Result<Bip353Resolution> {
    discover_with(
        alias,
        amount_sats,
        rail,
        |name| async move { crate::resolve_bip353(&name).await },
        || chrono::Utc::now().timestamp(),
    )
    .await
}

/// Check the profile against the original recipient and the discovered DNS commitment.
/// Receiver ownership and invoice validation remain separate handoff requirements.
pub fn verify_profile_commitment(
    alias: &str,
    record: &Bip353Resolution,
    signed: &crate::profile::SignedPaymentProfile,
    now: i64,
) -> Result<bool> {
    use sha2::Digest;
    record.require_fresh_dnssec_at(now)?;
    let logical = parse_bip353_name(&alias.to_ascii_lowercase())?;
    let split = managed(&logical.user, &logical.domain)
        && record.name == parse_bip353_name(&format!("{}@ark.{}", logical.user, logical.domain))?;
    if (!split && record.name != logical)
        || parse_bip353_name(&signed.profile.alias)? != logical
        || signed.profile.revoked
        || crate::crypto::is_profile_expired_at(&signed.profile, now)
        || !crate::crypto::verify_signed_profile(signed)?
    {
        return Ok(false);
    }
    let Some(hash) = parse_bip321(&record.bitcoin_uri)?.sp_profile_hash else {
        return Ok(false);
    };
    let bytes = crate::crypto::canonical_profile_bytes(&signed.profile)?;
    Ok(
        hash.eq_ignore_ascii_case(&crate::crypto::signed_profile_hash(signed)?)
            || hash.eq_ignore_ascii_case(&hex::encode(sha2::Sha256::digest(bytes))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn proof(alias: &str, uri: &str) -> Bip353Resolution {
        Bip353Resolution {
            name: parse_bip353_name(alias).unwrap(),
            bitcoin_uri: uri.into(),
            dnssec_validated: true,
            ttl_seconds: Some(10),
            resolved_at: 10,
            warnings: vec![],
        }
    }
    #[tokio::test]
    async fn split_names_and_owner_records() {
        for (rail,uri,expected) in [
            (MainnetRecord::Ark,"bitcoin:?ark=example","ana@ark.satspath.com"),
            (MainnetRecord::LightningProfile,"bitcoin:?sp-profile-hash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","ana@ark.satspath.com"),
            (MainnetRecord::Onchain,"bitcoin:1BoatSLRHtKNngkdXEeobR76b53LETtpyT","ana@btc.satspath.com"),
        ] {
            let mut names = vec![];
            let record=discover_with("₿Ana@satspath.com",1000,rail,|q| {
                names.push(q.clone());
                std::future::ready(Ok(proof(&q,if q=="ana@satspath.com" {"bitcoin:?lno=lno1example"}else{uri})))
            },||11).await.unwrap();
            assert_eq!(record.name,parse_bip353_name(expected).unwrap());
            assert_eq!(names.len(),if rail==MainnetRecord::Onchain {1}else{2});
        }
    }
    #[tokio::test]
    async fn offer_order_and_optional_ark_metadata() {
        for owner in [
            "bitcoin:?amount=0.00001000&lno=lno1owner",
            "bitcoin:?lno=lno1owner&amount=0.00001000",
        ] {
            let alias = "bob@satspath.com";
            let record = discover_with(
                alias,
                1000,
                MainnetRecord::Ark,
                |q| {
                    std::future::ready(Ok(proof(
                        &q,
                        if q == alias {
                            owner
                        } else {
                            "bitcoin:?ark=example&label=Coffee&message=Thanks"
                        },
                    )))
                },
                || 11,
            )
            .await
            .unwrap();
            assert_eq!(record.name.domain, "ark.satspath.com");
        }
    }

    #[tokio::test]
    async fn no_redirect_for_legacy_or_external_names() {
        for alias in [
            "chello@daemon.satspath.com",
            "chello@satspath.com",
            "signet-onchain@satspath.com",
            "mutinynet-ark@satspath.com",
            "a@example.org",
            "a_b@satspath.com",
        ] {
            assert!(discover_with(
                alias,
                1,
                MainnetRecord::Ark,
                |q| {
                    assert_eq!(q, alias);
                    std::future::ready(Err(invalid()))
                },
                || 11
            )
            .await
            .is_err());
        }
    }
    #[tokio::test]
    async fn missing_primary_and_invalid_proofs() {
        for (name, time, ok) in [
            ("a@ark.daemon.satspath.com", 11, true),
            ("b@ark.daemon.satspath.com", 11, false),
            ("a@ark.daemon.satspath.com", 20, false),
        ] {
            let result = discover_with(
                "a@daemon.satspath.com",
                1,
                MainnetRecord::Ark,
                |q| {
                    std::future::ready(if q.contains("@ark.") {
                        Ok(proof(name, "bitcoin:?ark=example"))
                    } else {
                        Err(invalid())
                    })
                },
                || time,
            )
            .await;
            assert_eq!(result.is_ok(), ok);
        }
    }
}
