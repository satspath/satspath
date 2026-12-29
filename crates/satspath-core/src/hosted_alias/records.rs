//! Mainnet DNS discovery for the hosted wallet. Keep the original alias for
//! display and the selected record name for proof verification and handoff.
use crate::{parse_bip353_name, resolve_bip353, Bip353Resolution, SatsPathError};

pub(super) fn managed(user: &str, domain: &str) -> bool {
    (match domain {
        "satspath.com" => !matches!(user, "chello" | "signet-onchain" | "mutinynet-ark"),
        "daemon.satspath.com" => user != "chello",
        _ => false,
    }) && !user.contains('_')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostedRecord {
    /// Unified URI, BOLT12 or signed profile commitment.
    Primary,
    Onchain,
    Ark,
    /// Explicit migration lookup only. Never retry automatically on a bad proof.
    LegacyDaemonArk,
}

/// Select a DNS subject. External domains and single-record exceptions stay intact.
pub fn record_alias(input: &str, record: HostedRecord) -> Result<String, SatsPathError> {
    let name = parse_bip353_name(input)?;
    let user = name.user.to_ascii_lowercase();
    let domain = name.domain.to_ascii_lowercase();
    let managed = managed(&user, &domain);
    let host = match record {
        HostedRecord::LegacyDaemonArk if managed && domain == "daemon.satspath.com" => {
            "ark.daemon.satspath.com".to_owned()
        }
        HostedRecord::LegacyDaemonArk => {
            return Err(SatsPathError::Bip353("no legacy Ark record".into()))
        }
        HostedRecord::Onchain if managed => format!("btc.{domain}"),
        HostedRecord::Ark if managed && domain == "daemon.satspath.com" => {
            "daemon.ark.satspath.com".to_owned()
        }
        HostedRecord::Ark if managed => "ark.satspath.com".to_owned(),
        _ => return Ok(format!("{}@{}", name.user, name.domain)),
    };
    Ok(format!("{user}@{host}"))
}

/// Resolve exactly one record with strict DNSSEC. Validate the returned URI for
/// the intended rail and amount before presenting a payment.
pub async fn resolve_record(
    input: &str,
    record: HostedRecord,
) -> Result<Bip353Resolution, SatsPathError> {
    resolve_bip353(&record_alias(input, record)?).await
}

/// LUD-16 discovery only. Fetch without redirects, credentials or caching.
/// The returned provider metadata does not establish ownership.
pub fn lightning_endpoint(input: &str) -> Result<String, SatsPathError> {
    let name = parse_bip353_name(input)?;
    let host = name.domain.to_ascii_lowercase();
    if !matches!(host.as_str(), "satspath.com" | "daemon.satspath.com") || name.user.contains('_') {
        return Err(SatsPathError::Bip353(
            "invalid hosted Lightning alias".into(),
        ));
    }
    Ok(format!(
        "https://{host}/.well-known/lnurlp/{}",
        name.user.to_ascii_lowercase()
    ))
}

#[cfg(test)]
mod tests {
    use super::{lightning_endpoint, record_alias, HostedRecord::*};

    #[tokio::test]
    async fn split_dns_requires_a_fresh_proof_for_the_selected_name() {
        use crate::{resolve_bip353_with, DnsTxtRecord, DnssecPolicy, MockDnsTxtResolver};
        let alias = record_alias("alice@daemon.satspath.com", Onchain).unwrap();
        let subject = "alice.user._bitcoin-payment.btc.daemon.satspath.com";
        let mut resolver = MockDnsTxtResolver::new();
        let mut txt = DnsTxtRecord {
            strings: vec!["bitcoin:1BoatSLRHtKNngkdXEeobR76b53LETtpyT".into()],
            dnssec_validated: true,
            ttl_seconds: Some(60),
        };
        resolver.insert(subject, txt.clone());
        let result = resolve_bip353_with(&resolver, &alias, DnssecPolicy::Strict, 100)
            .await
            .unwrap();
        assert_eq!(result.name.dns_name, subject);
        assert!(result
            .onchain_address_at(1000, bitcoin::Network::Bitcoin, 159)
            .is_ok());
        assert!(result
            .onchain_address_at(1000, bitcoin::Network::Bitcoin, 160)
            .is_err());
        txt.dnssec_validated = false;
        let mut unsigned = MockDnsTxtResolver::new();
        unsigned.insert(subject, txt);
        assert!(
            resolve_bip353_with(&unsigned, &alias, DnssecPolicy::Strict, 100)
                .await
                .is_err()
        );
    }

    #[test]
    fn lightning_uses_the_original_domain() {
        assert_eq!(
            lightning_endpoint("₿ALIce@Daemon.satspath.com").unwrap(),
            "https://daemon.satspath.com/.well-known/lnurlp/alice"
        );
        for bad in [
            "alice@btc.satspath.com",
            "a_b@satspath.com",
            "a@satspath.com.evil",
            "../a@satspath.com",
        ] {
            assert!(lightning_endpoint(bad).is_err());
        }
    }

    #[test]
    fn hosted_subjects() {
        let a = "₿Alice@Daemon.SatsPath.com";
        assert_eq!(
            record_alias(a, Onchain).unwrap(),
            "alice@btc.daemon.satspath.com"
        );
        assert_eq!(
            record_alias(a, Ark).unwrap(),
            "alice@daemon.ark.satspath.com"
        );
        assert_eq!(
            record_alias(a, LegacyDaemonArk).unwrap(),
            "alice@ark.daemon.satspath.com"
        );
        assert_eq!(
            record_alias("a@satspath.com", Ark).unwrap(),
            "a@ark.satspath.com"
        );
        assert_eq!(
            record_alias("a@satspath.com", Onchain).unwrap(),
            "a@btc.satspath.com"
        );
        assert_eq!(
            record_alias("a@satspath.com", Primary).unwrap(),
            "a@satspath.com"
        );
        for alias in [
            "a@satspath.com.example",
            "chello@daemon.satspath.com",
            "chello@satspath.com",
            "mutinynet-ark@satspath.com",
            "signet-onchain@satspath.com",
            "a@btc.satspath.com",
        ] {
            assert_eq!(record_alias(alias, Ark).unwrap(), alias);
            assert_eq!(record_alias(alias, Onchain).unwrap(), alias);
            assert!(record_alias(alias, LegacyDaemonArk).is_err());
        }
        assert!(record_alias("a@@satspath.com", Ark).is_err());
    }
}
