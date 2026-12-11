//! Integration tests for BIP-353 local cryptographic DNSSEC validation (Issue #152).
//!
//! Validates:
//! 1. Presence, decoding, and RFC 4034 key-tag verification of bundled ICANN root trust anchors
//!    (active KSK `38696`, standby KSK `20326`, and historical KSK `19036`).
//! 2. Deterministic offline cryptographic chain validation (`verify_dnssec_zone_chain`) across
//!    `. -> dev. -> satspath.dev. -> rodrigo.user._bitcoin-payment.satspath.dev.`.
//! 3. Deterministic in-process authoritative DNSSEC server fixture wrapped by
//!    [`HickoryDnssecTxtResolver::with_dns_handle`] verifying:
//!    - Valid signed DNSSEC zone hierarchy succeeds under [`DnssecPolicy::Strict`].
//!    - Tampered / bogus `RRSIG` signature fails closed.
//!    - Tampered `DS` delegation digest fails closed.
//!    - Unsigned zone (missing `RRSIG`) fails closed with [`SatsPathError::DnssecUnavailable`].
//! 4. End-to-end [`Bip353Resolver`] `sp-profile` ownership verification and refusal to
//!    synthesize profiles when no `sp-profile` pointer is present.

use std::pin::Pin;
use std::sync::Arc;

use futures_util::{future, stream, Stream};
use hickory_resolver::proto::error::ProtoError;
use hickory_resolver::proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_resolver::proto::rr::dnssec::rdata::{DNSSECRData, DNSKEY, DS, NSEC, NSEC3, RRSIG};
use hickory_resolver::proto::rr::dnssec::{
    tbs, Algorithm, DigestType, KeyFormat, KeyPair, Nsec3HashAlgorithm, Private, PublicKeyBuf,
    TrustAnchor, Verifier,
};
use hickory_resolver::proto::rr::rdata::{CNAME, SOA, TXT};
use hickory_resolver::proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_resolver::proto::xfer::{DnsHandle, DnsRequest, DnsResponse};

use satspath_core::bip353::{
    resolve_bip353_with, DnsTxtRecord, DnsTxtResolver, DnssecPolicy, MockDnsTxtResolver,
};
use satspath_core::crypto::{generate_identity_keypair, sign_profile};
use satspath_core::pointer::BitcoinNetwork;
use satspath_core::profile::{PaymentMethod, PaymentProfile};
use satspath_core::resolver::{ChainResolver, ProfileResolver};
use satspath_core::resolvers::bip353::{
    root_trust_anchors, verify_dnssec_zone_chain, Bip353Resolver, DnssecResponseTransport,
    DnssecZoneLink, HickoryDnssecTxtResolver, ICANN_ROOT_KSK_20326_TAG, ICANN_ROOT_KSK_38696_B64,
    ICANN_ROOT_KSK_38696_TAG,
};
use satspath_core::SatsPathError;

// ─── Helper: Sign an RRset with an ECDSA P-256 KeyPair ──────────────────────────

/// Construct a signed `RRSIG` record covering `records` using `keypair` and `dnskey`.
#[allow(clippy::too_many_arguments)]
fn sign_rrset(
    owner_name: &Name,
    signer_name: &Name,
    record_type: RecordType,
    records: &[Record],
    keypair: &KeyPair<Private>,
    dnskey: &DNSKEY,
    inception: u32,
    expiration: u32,
) -> (RRSIG, Record) {
    let key_tag = dnskey.calculate_key_tag().expect("valid key tag");
    let num_labels = owner_name.num_labels();
    let orig_ttl = records.first().map(Record::ttl).unwrap_or(300);

    let pre_rrsig = RRSIG::new(
        record_type,
        Algorithm::ECDSAP256SHA256,
        num_labels,
        orig_ttl,
        expiration,
        inception,
        key_tag,
        signer_name.clone(),
        Vec::new(),
    );

    let tbs_bytes =
        tbs::rrset_tbs_with_sig(owner_name, DNSClass::IN, &pre_rrsig, records).expect("rrset_tbs");
    let sig_bytes = keypair
        .sign(Algorithm::ECDSAP256SHA256, &tbs_bytes)
        .expect("ecdsa sign");

    let rrsig = RRSIG::new(
        record_type,
        Algorithm::ECDSAP256SHA256,
        num_labels,
        orig_ttl,
        expiration,
        inception,
        key_tag,
        signer_name.clone(),
        sig_bytes,
    );

    // Sanity check: DNSKEY must verify the RRSIG we just created
    dnskey
        .verify_rrsig(owner_name, DNSClass::IN, &rrsig, records)
        .expect("self-check verify_rrsig");

    let rrsig_record = Record::from_rdata(
        owner_name.clone(),
        orig_ttl,
        RData::DNSSEC(DNSSECRData::RRSIG(rrsig.clone())),
    );
    (rrsig, rrsig_record)
}

/// Complete signed DNSSEC fixture across `. -> dev. -> satspath.dev. -> rodrigo.user._bitcoin-payment.satspath.dev.`.
struct SignedDnssecFixture {
    trust_anchor: TrustAnchor,
    chain: Vec<DnssecZoneLink>,
    zone_keypairs: Vec<KeyPair<Private>>,
    txt_owner: Name,
    txt_records: Vec<Record>,
    txt_rrsigs: Vec<RRSIG>,
    txt_rrsig_records: Vec<Record>,
    now: u32,
}

impl SignedDnssecFixture {
    /// Generate an ephemeral DNS signing key for the offline fixture.
    fn gen_ecdsa_keypair() -> KeyPair<Private> {
        let pkcs8 = KeyPair::<Private>::generate_pkcs8(Algorithm::ECDSAP256SHA256)
            .expect("generate pkcs8 ecdsa keypair");
        KeyFormat::Pkcs8
            .decode_key(&pkcs8, None, Algorithm::ECDSAP256SHA256)
            .expect("parse pkcs8 ecdsa keypair")
    }

    /// Build a complete signed root-to-leaf chain for the supplied TXT payload.
    fn build(uri_payload: &str) -> Self {
        Self::build_at(uri_payload, 1_700_000_000)
    }

    /// Build a complete signed root-to-leaf chain for the supplied TXT payload at an explicit timestamp.
    fn build_at(uri_payload: &str, now: u32) -> Self {
        Self::build_txt_records_at(
            vec![TXT::new(vec![uri_payload.to_string()])],
            DigestType::SHA256,
            now,
        )
    }

    /// Build an expired signed root-to-leaf chain whose validity window expired before `now`.
    fn build_expired(uri_payload: &str, now: u32) -> Self {
        let inception = now.saturating_sub(7200);
        let expiration = now.saturating_sub(3600);
        Self::build_with_window(
            vec![TXT::new(vec![uri_payload.to_string()])],
            DigestType::SHA256,
            now,
            inception,
            expiration,
        )
    }

    /// Sign arbitrary TXT bytes and delegation digests without using network services.
    fn build_txt_records(txts: Vec<TXT>, digest_type: DigestType) -> Self {
        Self::build_txt_records_at(txts, digest_type, 1_700_000_000)
    }

    /// Sign arbitrary TXT bytes and delegation digests at an explicit timestamp.
    fn build_txt_records_at(txts: Vec<TXT>, digest_type: DigestType, now: u32) -> Self {
        let inception = now.saturating_sub(3600);
        let expiration = now.saturating_add(86400);
        Self::build_with_window(txts, digest_type, now, inception, expiration)
    }

    /// Sign arbitrary TXT bytes and delegation digests with an explicit validity window.
    fn build_with_window(
        txts: Vec<TXT>,
        digest_type: DigestType,
        now: u32,
        inception: u32,
        expiration: u32,
    ) -> Self {
        Self::build_with_root_status(txts, digest_type, now, inception, expiration, false)
    }

    fn build_with_root_status(
        txts: Vec<TXT>,
        digest_type: DigestType,
        now: u32,
        inception: u32,
        expiration: u32,
        revoked: bool,
    ) -> Self {
        // 1. Root zone (.)
        let root_name = Name::from_ascii(".").unwrap();
        let root_kp = Self::gen_ecdsa_keypair();
        let key = root_kp.to_dnskey(Algorithm::ECDSAP256SHA256).unwrap();
        let root_dnskey = DNSKEY::new(
            key.zone_key(),
            key.secure_entry_point(),
            revoked,
            key.algorithm(),
            key.public_key().to_vec(),
        );
        let root_dnskey_rec = Record::from_rdata(
            root_name.clone(),
            3600,
            RData::DNSSEC(DNSSECRData::DNSKEY(root_dnskey.clone())),
        );
        let (root_dnskey_rrsig, _) = sign_rrset(
            &root_name,
            &root_name,
            RecordType::DNSKEY,
            std::slice::from_ref(&root_dnskey_rec),
            &root_kp,
            &root_dnskey,
            inception,
            expiration,
        );

        let mut trust_anchor = TrustAnchor::new();
        let root_pk_buf = PublicKeyBuf::new(root_dnskey.public_key().to_vec());
        trust_anchor.insert_trust_anchor(&root_pk_buf);

        // 2. TLD zone (dev.)
        let tld_name = Name::from_ascii("dev.").unwrap();
        let tld_kp = Self::gen_ecdsa_keypair();
        let tld_dnskey = tld_kp.to_dnskey(Algorithm::ECDSAP256SHA256).unwrap();
        let tld_dnskey_rec = Record::from_rdata(
            tld_name.clone(),
            3600,
            RData::DNSSEC(DNSSECRData::DNSKEY(tld_dnskey.clone())),
        );
        let (tld_dnskey_rrsig, _) = sign_rrset(
            &tld_name,
            &tld_name,
            RecordType::DNSKEY,
            std::slice::from_ref(&tld_dnskey_rec),
            &tld_kp,
            &tld_dnskey,
            inception,
            expiration,
        );

        let tld_ds_digest = tld_dnskey
            .to_digest(&tld_name, digest_type)
            .expect("tld digest");
        let tld_ds = DS::new(
            tld_dnskey.calculate_key_tag().unwrap(),
            Algorithm::ECDSAP256SHA256,
            digest_type,
            tld_ds_digest.as_ref().to_vec(),
        );
        let tld_ds_rec = Record::from_rdata(
            tld_name.clone(),
            3600,
            RData::DNSSEC(DNSSECRData::DS(tld_ds)),
        );
        let (tld_ds_rrsig, _) = sign_rrset(
            &tld_name,
            &root_name,
            RecordType::DS,
            std::slice::from_ref(&tld_ds_rec),
            &root_kp,
            &root_dnskey,
            inception,
            expiration,
        );

        // 3. Domain zone (satspath.dev.)
        let domain_name = Name::from_ascii("satspath.dev.").unwrap();
        let domain_kp = Self::gen_ecdsa_keypair();
        let domain_dnskey = domain_kp.to_dnskey(Algorithm::ECDSAP256SHA256).unwrap();
        let domain_dnskey_rec = Record::from_rdata(
            domain_name.clone(),
            3600,
            RData::DNSSEC(DNSSECRData::DNSKEY(domain_dnskey.clone())),
        );
        let (domain_dnskey_rrsig, _) = sign_rrset(
            &domain_name,
            &domain_name,
            RecordType::DNSKEY,
            std::slice::from_ref(&domain_dnskey_rec),
            &domain_kp,
            &domain_dnskey,
            inception,
            expiration,
        );

        let domain_ds_digest = domain_dnskey
            .to_digest(&domain_name, digest_type)
            .expect("domain digest");
        let domain_ds = DS::new(
            domain_dnskey.calculate_key_tag().unwrap(),
            Algorithm::ECDSAP256SHA256,
            digest_type,
            domain_ds_digest.as_ref().to_vec(),
        );
        let domain_ds_rec = Record::from_rdata(
            domain_name.clone(),
            3600,
            RData::DNSSEC(DNSSECRData::DS(domain_ds)),
        );
        let (domain_ds_rrsig, _) = sign_rrset(
            &domain_name,
            &tld_name,
            RecordType::DS,
            std::slice::from_ref(&domain_ds_rec),
            &tld_kp,
            &tld_dnskey,
            inception,
            expiration,
        );

        // 4. Leaf TXT record (rodrigo.user._bitcoin-payment.satspath.dev.)
        let txt_owner = Name::from_ascii("rodrigo.user._bitcoin-payment.satspath.dev.").unwrap();
        let txt_records: Vec<_> = txts
            .into_iter()
            .map(|txt| Record::from_rdata(txt_owner.clone(), 1800, RData::TXT(txt)))
            .collect();
        let (txt_rrsig, txt_rrsig_rec) = sign_rrset(
            &txt_owner,
            &domain_name,
            RecordType::TXT,
            &txt_records,
            &domain_kp,
            &domain_dnskey,
            inception,
            expiration,
        );

        let chain = vec![
            DnssecZoneLink {
                zone_name: root_name,
                dnskey_records: vec![root_dnskey_rec],
                dnskey_rrsigs: vec![root_dnskey_rrsig],
                parent_ds_records: Vec::new(),
                parent_ds_rrsigs: Vec::new(),
            },
            DnssecZoneLink {
                zone_name: tld_name,
                dnskey_records: vec![tld_dnskey_rec],
                dnskey_rrsigs: vec![tld_dnskey_rrsig],
                parent_ds_records: vec![tld_ds_rec],
                parent_ds_rrsigs: vec![tld_ds_rrsig],
            },
            DnssecZoneLink {
                zone_name: domain_name,
                dnskey_records: vec![domain_dnskey_rec],
                dnskey_rrsigs: vec![domain_dnskey_rrsig],
                parent_ds_records: vec![domain_ds_rec],
                parent_ds_rrsigs: vec![domain_ds_rrsig],
            },
        ];

        Self {
            trust_anchor,
            chain,
            zone_keypairs: vec![root_kp, tld_kp, domain_kp],
            txt_owner,
            txt_records,
            txt_rrsigs: vec![txt_rrsig],
            txt_rrsig_records: vec![txt_rrsig_rec],
            now,
        }
    }

    /// Validate this fixture at an explicit time, independent of the wall clock.
    fn verify_at(&self, now: u32) -> satspath_core::Result<Vec<DnsTxtRecord>> {
        verify_dnssec_zone_chain(
            &self.trust_anchor,
            &self.chain,
            &self.txt_owner,
            &self.txt_records,
            &self.txt_rrsigs,
            now,
        )
    }
}

// ─── In-Process Authoritative DNSSEC Fixture Handle ─────────────────────────────

type NegativeResponseEntry = (Name, RecordType, ResponseCode, Vec<Record>);

/// Encode raw digest bytes into RFC 4648 Section 7 (`base32hex` / `BASE32_DNSSEC`) without padding.
fn encode_base32hex(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let mut out = String::new();
    let mut buffer = 0u32;
    let mut bits = 0u8;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

/// Deterministic in-process [`DnsHandle`] serving signed, bogus, and unsigned zones.
#[derive(Clone)]
struct InProcessAuthoritativeDnssecServer {
    records: Arc<Vec<(Name, RecordType, Vec<Record>)>>,
    negative_responses: Arc<Vec<NegativeResponseEntry>>,
}

impl InProcessAuthoritativeDnssecServer {
    /// Serve fixture records and deliberate invalid variants through a DNS handle.
    fn from_fixture(fixture: &SignedDnssecFixture) -> Self {
        let mut entries = Vec::new();
        let mut negative_responses = Vec::new();

        for link in &fixture.chain {
            let mut dnskey_ans = link.dnskey_records.clone();
            for sig in &link.dnskey_rrsigs {
                dnskey_ans.push(Record::from_rdata(
                    link.zone_name.clone(),
                    3600,
                    RData::DNSSEC(DNSSECRData::RRSIG(sig.clone())),
                ));
            }
            entries.push((link.zone_name.clone(), RecordType::DNSKEY, dnskey_ans));

            if !link.parent_ds_records.is_empty() {
                let mut ds_ans = link.parent_ds_records.clone();
                for sig in &link.parent_ds_rrsigs {
                    ds_ans.push(Record::from_rdata(
                        link.zone_name.clone(),
                        3600,
                        RData::DNSSEC(DNSSECRData::RRSIG(sig.clone())),
                    ));
                }
                entries.push((link.zone_name.clone(), RecordType::DS, ds_ans));
            }
        }

        // Valid signed TXT record
        let mut valid_txt = fixture.txt_records.clone();
        valid_txt.extend(fixture.txt_rrsig_records.clone());
        entries.push((
            fixture.txt_owner.clone(),
            RecordType::TXT,
            valid_txt.clone(),
        ));

        // Bogus TXT record (signature corrupted)
        let bogus_name = Name::from_ascii("bogus.user._bitcoin-payment.satspath.dev.").unwrap();
        let bogus_txt_rec = Record::from_rdata(
            bogus_name.clone(),
            1800,
            RData::TXT(TXT::new(vec![
                "bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".to_string(),
            ])),
        );
        let mut corrupted_sig_bytes = fixture.txt_rrsigs[0].sig().to_vec();
        corrupted_sig_bytes[0] ^= 0xff;
        let bogus_rrsig = RRSIG::new(
            RecordType::TXT,
            Algorithm::ECDSAP256SHA256,
            bogus_name.num_labels(),
            1800,
            fixture.txt_rrsigs[0].sig_expiration(),
            fixture.txt_rrsigs[0].sig_inception(),
            fixture.txt_rrsigs[0].key_tag(),
            fixture.txt_rrsigs[0].signer_name().clone(),
            corrupted_sig_bytes,
        );
        let bogus_rrsig_rec = Record::from_rdata(
            bogus_name.clone(),
            1800,
            RData::DNSSEC(DNSSECRData::RRSIG(bogus_rrsig)),
        );
        entries.push((
            bogus_name,
            RecordType::TXT,
            vec![bogus_txt_rec, bogus_rrsig_rec],
        ));

        // Unsigned TXT record (no RRSIG attached)
        let unsigned_name =
            Name::from_ascii("unsigned.user._bitcoin-payment.satspath.dev.").unwrap();
        let unsigned_txt_rec = Record::from_rdata(
            unsigned_name.clone(),
            1800,
            RData::TXT(TXT::new(vec![
                "bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".to_string(),
            ])),
        );
        entries.push((unsigned_name, RecordType::TXT, vec![unsigned_txt_rec]));

        // Signed SOA for satspath.dev. negative responses
        let domain_name = Name::from_ascii("satspath.dev.").unwrap();
        let domain_kp = &fixture.zone_keypairs[2];
        let Some(RData::DNSSEC(DNSSECRData::DNSKEY(domain_dnskey))) =
            fixture.chain[2].dnskey_records[0].data()
        else {
            panic!("domain DNSKEY must exist");
        };
        let inception = fixture.txt_rrsigs[0].sig_inception();
        let expiration = fixture.txt_rrsigs[0].sig_expiration();

        let soa_rec = Record::from_rdata(
            domain_name.clone(),
            3600,
            RData::SOA(SOA::new(
                Name::from_ascii("ns1.satspath.dev.").unwrap(),
                Name::from_ascii("hostmaster.satspath.dev.").unwrap(),
                2026102001,
                3600,
                600,
                86400,
                300,
            )),
        );
        let (_, soa_rrsig_rec) = sign_rrset(
            &domain_name,
            &domain_name,
            RecordType::SOA,
            std::slice::from_ref(&soa_rec),
            domain_kp,
            domain_dnskey,
            inception,
            expiration,
        );

        // Signed CNAME redirection: rodrigo-cname -> rodrigo
        let cname_owner =
            Name::from_ascii("rodrigo-cname.user._bitcoin-payment.satspath.dev.").unwrap();
        let cname_rec = Record::from_rdata(
            cname_owner.clone(),
            300,
            RData::CNAME(CNAME(fixture.txt_owner.clone())),
        );
        let (_, cname_rrsig_rec) = sign_rrset(
            &cname_owner,
            &domain_name,
            RecordType::CNAME,
            std::slice::from_ref(&cname_rec),
            domain_kp,
            domain_dnskey,
            inception,
            expiration,
        );
        let mut cname_answers = vec![cname_rec, cname_rrsig_rec];
        cname_answers.extend(valid_txt.clone());
        entries.push((cname_owner, RecordType::TXT, cname_answers));

        // 1. Authenticated NSEC NXDomain
        let nsec_nxdomain_qname =
            Name::from_ascii("nsec-nxdomain.user._bitcoin-payment.satspath.dev.").unwrap();
        let nsec_nxdomain_rec = Record::from_rdata(
            domain_name.clone(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                Name::from_ascii("zzz.satspath.dev.").unwrap(),
                vec![
                    RecordType::SOA,
                    RecordType::DNSKEY,
                    RecordType::RRSIG,
                    RecordType::NSEC,
                ],
            ))),
        );
        let (_, nsec_nxdomain_rrsig_rec) = sign_rrset(
            &domain_name,
            &domain_name,
            RecordType::NSEC,
            std::slice::from_ref(&nsec_nxdomain_rec),
            domain_kp,
            domain_dnskey,
            inception,
            expiration,
        );
        negative_responses.push((
            nsec_nxdomain_qname,
            RecordType::TXT,
            ResponseCode::NXDomain,
            vec![
                soa_rec.clone(),
                soa_rrsig_rec.clone(),
                nsec_nxdomain_rec,
                nsec_nxdomain_rrsig_rec,
            ],
        ));

        // 2. Authenticated NSEC NODATA (NoError + empty answer + exact-name NSEC without TXT/CNAME)
        let nsec_nodata_qname =
            Name::from_ascii("nsec-nodata.user._bitcoin-payment.satspath.dev.").unwrap();
        let nsec_nodata_rec = Record::from_rdata(
            nsec_nodata_qname.clone(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                Name::from_ascii("zzz.satspath.dev.").unwrap(),
                vec![RecordType::A, RecordType::RRSIG, RecordType::NSEC],
            ))),
        );
        let (_, nsec_nodata_rrsig_rec) = sign_rrset(
            &nsec_nodata_qname,
            &domain_name,
            RecordType::NSEC,
            std::slice::from_ref(&nsec_nodata_rec),
            domain_kp,
            domain_dnskey,
            inception,
            expiration,
        );
        negative_responses.push((
            nsec_nodata_qname,
            RecordType::TXT,
            ResponseCode::NoError,
            vec![
                soa_rec.clone(),
                soa_rrsig_rec.clone(),
                nsec_nodata_rec,
                nsec_nodata_rrsig_rec,
            ],
        ));

        // 3. Authenticated NSEC3 NXDomain (RFC 5155 closest-encloser proof)
        let nsec3_nxdomain_qname =
            Name::from_ascii("nsec3-nxdomain.user._bitcoin-payment.satspath.dev.").unwrap();
        let ce_hash = Nsec3HashAlgorithm::SHA1
            .hash(&[], &domain_name, 0)
            .expect("sha1 ce hash");
        let nsec3_ce_owner_name = Name::from_ascii(format!(
            "{}.satspath.dev.",
            encode_base32hex(ce_hash.as_ref())
        ))
        .unwrap();
        let nsec3_ce_rec = Record::from_rdata(
            nsec3_ce_owner_name.clone(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC3(NSEC3::new(
                Nsec3HashAlgorithm::SHA1,
                false,
                0,
                Vec::new(),
                vec![0xfe; 20],
                vec![
                    RecordType::SOA,
                    RecordType::DNSKEY,
                    RecordType::RRSIG,
                    RecordType::NSEC3,
                ],
            ))),
        );
        let (_, nsec3_ce_rrsig_rec) = sign_rrset(
            &nsec3_ce_owner_name,
            &domain_name,
            RecordType::NSEC3,
            std::slice::from_ref(&nsec3_ce_rec),
            domain_kp,
            domain_dnskey,
            inception,
            expiration,
        );

        let nsec3_nx_owner_hash = vec![0xfe; 20];
        let nsec3_nx_next_hash = vec![0xfd; 20];
        let nsec3_nx_owner_name = Name::from_ascii(format!(
            "{}.satspath.dev.",
            encode_base32hex(&nsec3_nx_owner_hash)
        ))
        .unwrap();
        let nsec3_nx_rec = Record::from_rdata(
            nsec3_nx_owner_name.clone(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC3(NSEC3::new(
                Nsec3HashAlgorithm::SHA1,
                false,
                0,
                Vec::new(),
                nsec3_nx_next_hash.clone(),
                vec![RecordType::RRSIG],
            ))),
        );
        let (_, nsec3_nx_rrsig_rec) = sign_rrset(
            &nsec3_nx_owner_name,
            &domain_name,
            RecordType::NSEC3,
            std::slice::from_ref(&nsec3_nx_rec),
            domain_kp,
            domain_dnskey,
            inception,
            expiration,
        );
        negative_responses.push((
            nsec3_nxdomain_qname,
            RecordType::TXT,
            ResponseCode::NXDomain,
            vec![
                soa_rec.clone(),
                soa_rrsig_rec.clone(),
                nsec3_ce_rec.clone(),
                nsec3_ce_rrsig_rec.clone(),
                nsec3_nx_rec.clone(),
                nsec3_nx_rrsig_rec.clone(),
            ],
        ));

        // 4. Authenticated NSEC3 NODATA (exact hash match without TXT/CNAME)
        let nsec3_nodata_qname =
            Name::from_ascii("nsec3-nodata.user._bitcoin-payment.satspath.dev.").unwrap();
        let nodata_hash = Nsec3HashAlgorithm::SHA1
            .hash(&[], &nsec3_nodata_qname, 0)
            .expect("sha1 nsec3 hash");
        let nsec3_nodata_owner_name = Name::from_ascii(format!(
            "{}.satspath.dev.",
            encode_base32hex(nodata_hash.as_ref())
        ))
        .unwrap();
        let nsec3_nodata_rec = Record::from_rdata(
            nsec3_nodata_owner_name.clone(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC3(NSEC3::new(
                Nsec3HashAlgorithm::SHA1,
                false,
                0,
                Vec::new(),
                vec![0xff; 20],
                vec![RecordType::A, RecordType::RRSIG],
            ))),
        );
        let (_, nsec3_nodata_rrsig_rec) = sign_rrset(
            &nsec3_nodata_owner_name,
            &domain_name,
            RecordType::NSEC3,
            std::slice::from_ref(&nsec3_nodata_rec),
            domain_kp,
            domain_dnskey,
            inception,
            expiration,
        );
        negative_responses.push((
            nsec3_nodata_qname,
            RecordType::TXT,
            ResponseCode::NoError,
            vec![
                soa_rec.clone(),
                soa_rrsig_rec.clone(),
                nsec3_nodata_rec,
                nsec3_nodata_rrsig_rec,
            ],
        ));

        // 5. Unauthenticated NXDomain (SOA without NSEC/NSEC3 proof)
        let unauth_nxdomain_qname =
            Name::from_ascii("unauth-nxdomain.user._bitcoin-payment.satspath.dev.").unwrap();
        negative_responses.push((
            unauth_nxdomain_qname,
            RecordType::TXT,
            ResponseCode::NXDomain,
            vec![soa_rec.clone(), soa_rrsig_rec.clone()],
        ));

        // 6. Expired NSEC3 NXDomain (expired RRSIGs)
        let nsec3_expired_qname =
            Name::from_ascii("nsec3-expired.user._bitcoin-payment.satspath.dev.").unwrap();
        let expired_inception = inception.saturating_sub(7200);
        let expired_expiration = inception.saturating_sub(3600);
        let (_, soa_expired_rrsig_rec) = sign_rrset(
            &domain_name,
            &domain_name,
            RecordType::SOA,
            std::slice::from_ref(&soa_rec),
            domain_kp,
            domain_dnskey,
            expired_inception,
            expired_expiration,
        );
        let (_, nsec3_expired_rrsig_rec) = sign_rrset(
            &nsec3_nx_owner_name,
            &domain_name,
            RecordType::NSEC3,
            std::slice::from_ref(&nsec3_nx_rec),
            domain_kp,
            domain_dnskey,
            expired_inception,
            expired_expiration,
        );
        negative_responses.push((
            nsec3_expired_qname,
            RecordType::TXT,
            ResponseCode::NXDomain,
            vec![
                soa_rec.clone(),
                soa_expired_rrsig_rec,
                nsec3_ce_rec.clone(),
                nsec3_ce_rrsig_rec.clone(),
                nsec3_nx_rec.clone(),
                nsec3_expired_rrsig_rec,
            ],
        ));

        // 7. Opt-Out NSEC3 NXDomain (covering record has opt_out = true)
        let nsec3_optout_qname =
            Name::from_ascii("nsec3-optout.user._bitcoin-payment.satspath.dev.").unwrap();
        let nsec3_optout_rec = Record::from_rdata(
            nsec3_nx_owner_name.clone(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC3(NSEC3::new(
                Nsec3HashAlgorithm::SHA1,
                true, // opt_out = true!
                0,
                Vec::new(),
                nsec3_nx_next_hash.clone(),
                vec![RecordType::RRSIG],
            ))),
        );
        let (_, nsec3_optout_rrsig_rec) = sign_rrset(
            &nsec3_nx_owner_name,
            &domain_name,
            RecordType::NSEC3,
            std::slice::from_ref(&nsec3_optout_rec),
            domain_kp,
            domain_dnskey,
            inception,
            expiration,
        );
        negative_responses.push((
            nsec3_optout_qname,
            RecordType::TXT,
            ResponseCode::NXDomain,
            vec![
                soa_rec.clone(),
                soa_rrsig_rec.clone(),
                nsec3_ce_rec.clone(),
                nsec3_ce_rrsig_rec.clone(),
                nsec3_optout_rec,
                nsec3_optout_rrsig_rec,
            ],
        ));

        // 8. Parent-zone NXDomain proof (SOA and NSEC3 are from parent zone "dev." instead of authoritative "satspath.dev.")
        let parent_proof_qname =
            Name::from_ascii("parent-proof.user._bitcoin-payment.satspath.dev.").unwrap();
        let dev_zone_name = Name::from_ascii("dev.").unwrap();
        let dev_kp = &fixture.zone_keypairs[1];
        let Some(RData::DNSSEC(DNSSECRData::DNSKEY(dev_dnskey))) =
            fixture.chain[1].dnskey_records[0].data()
        else {
            panic!("dev DNSKEY must exist");
        };
        let dev_soa_rec = Record::from_rdata(
            dev_zone_name.clone(),
            3600,
            RData::SOA(SOA::new(
                Name::from_ascii("ns1.dev.").unwrap(),
                Name::from_ascii("hostmaster.dev.").unwrap(),
                2026102001,
                3600,
                600,
                86400,
                300,
            )),
        );
        let (_, dev_soa_rrsig_rec) = sign_rrset(
            &dev_zone_name,
            &dev_zone_name,
            RecordType::SOA,
            std::slice::from_ref(&dev_soa_rec),
            dev_kp,
            dev_dnskey,
            inception,
            expiration,
        );
        let dev_nsec3_owner_hash = vec![0xfe; 20];
        let dev_nsec3_next_hash = vec![0xfd; 20];
        let dev_nsec3_owner_name =
            Name::from_ascii(format!("{}.dev.", encode_base32hex(&dev_nsec3_owner_hash))).unwrap();
        let dev_nsec3_rec = Record::from_rdata(
            dev_nsec3_owner_name.clone(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC3(NSEC3::new(
                Nsec3HashAlgorithm::SHA1,
                false,
                0,
                Vec::new(),
                dev_nsec3_next_hash,
                vec![RecordType::SOA, RecordType::RRSIG],
            ))),
        );
        let (_, dev_nsec3_rrsig_rec) = sign_rrset(
            &dev_nsec3_owner_name,
            &dev_zone_name,
            RecordType::NSEC3,
            std::slice::from_ref(&dev_nsec3_rec),
            dev_kp,
            dev_dnskey,
            inception,
            expiration,
        );
        negative_responses.push((
            parent_proof_qname,
            RecordType::TXT,
            ResponseCode::NXDomain,
            vec![
                dev_soa_rec,
                dev_soa_rrsig_rec,
                dev_nsec3_rec,
                dev_nsec3_rrsig_rec,
            ],
        ));

        Self {
            records: Arc::new(entries),
            negative_responses: Arc::new(negative_responses),
        }
    }
}

impl DnsHandle for InProcessAuthoritativeDnssecServer {
    type Response =
        Pin<Box<dyn Stream<Item = std::result::Result<DnsResponse, ProtoError>> + Send>>;
    type Error = ProtoError;

    /// Answer a query directly from the fixture record set.
    fn send<R: Into<DnsRequest>>(&self, request: R) -> Self::Response {
        let response = DnsResponse::from_message(self.answer(&request.into()));
        Box::pin(stream::once(future::ready(response)))
    }
}

impl InProcessAuthoritativeDnssecServer {
    fn answer(&self, req: &Message) -> Message {
        let query = req.queries().first().cloned().expect("query present");
        let qname = query.name().clone();
        let qtype = query.query_type();

        let mut msg = Message::new();
        msg.set_id(req.id());
        msg.set_message_type(MessageType::Response);
        msg.set_op_code(OpCode::Query);
        msg.set_response_code(ResponseCode::NoError);
        msg.add_query(query);

        if let Some((_, _, rcode, authority_recs)) = self
            .negative_responses
            .iter()
            .find(|(name, rtype, _, _)| name == &qname && *rtype == qtype)
        {
            msg.set_response_code(*rcode);
            for r in authority_recs {
                msg.add_name_server(r.clone());
            }
        } else {
            for (name, rtype, recs) in self.records.iter() {
                if name == &qname && *rtype == qtype {
                    for r in recs {
                        msg.add_answer(r.clone());
                    }
                }
            }
        }

        msg
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────────

/// Verify bundled trust anchors include the expected ICANN keys.
#[test]
fn test_root_trust_anchors_bundle_active_and_historical_ksks() {
    let anchor = root_trust_anchors();
    assert!(
        anchor.len() >= 3,
        "trust anchor bundle must contain at least 3 root keys (19036, 20326, 38696), found {}",
        anchor.len()
    );

    let ksk_38696_bytes = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        ICANN_ROOT_KSK_38696_B64,
    )
    .unwrap();
    assert!(
        anchor.contains_dnskey_bytes(&ksk_38696_bytes),
        "trust anchor bundle must contain active KSK 38696 key bytes"
    );

    let dnskey_38696 = DNSKEY::new(true, true, false, Algorithm::RSASHA256, ksk_38696_bytes);
    assert_eq!(
        dnskey_38696.calculate_key_tag().unwrap(),
        ICANN_ROOT_KSK_38696_TAG
    );

    // Verify historical/standby KSK 20326 is also present in the default anchor set
    let mut found_20326 = false;
    let mut found_19036 = false;
    for idx in 0..anchor.len() {
        let key_bytes = anchor.get(idx).to_vec();
        let dnskey = DNSKEY::new(true, true, false, Algorithm::RSASHA256, key_bytes);
        if let Ok(tag) = dnskey.calculate_key_tag() {
            if tag == ICANN_ROOT_KSK_20326_TAG {
                found_20326 = true;
            }
            if tag == 19036 {
                found_19036 = true;
            }
        }
    }
    assert!(found_20326, "KSK 20326 must be present in trust anchors");
    assert!(found_19036, "KSK 19036 must be present in trust anchors");
}

/// Validate signed chains and reject tampered data and unsigned delegations.
#[test]
fn test_embedded_dnssec_zone_chain_valid_tampered_and_unsigned() {
    let uri = "bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
    let fixture = SignedDnssecFixture::build(uri);

    // 1. Valid 3-zone chain (Root -> dev. -> satspath.dev. -> TXT) succeeds
    let records = verify_dnssec_zone_chain(
        &fixture.trust_anchor,
        &fixture.chain,
        &fixture.txt_owner,
        &fixture.txt_records,
        &fixture.txt_rrsigs,
        fixture.now,
    )
    .expect("valid DNSSEC zone chain must pass cryptographic verification");

    assert_eq!(records.len(), 1);
    assert!(records[0].dnssec_validated);
    assert_eq!(records[0].reconstruct(), uri);

    // 2. Tampered TXT RDATA fails cryptographic RRSIG check
    let tampered_txt = vec![Record::from_rdata(
        fixture.txt_owner.clone(),
        1800,
        RData::TXT(TXT::new(vec![
            "bitcoin:1BoatSLRHtKNngkdXEeobR76b53LETtpyT".to_string()
        ])),
    )];
    let err = verify_dnssec_zone_chain(
        &fixture.trust_anchor,
        &fixture.chain,
        &fixture.txt_owner,
        &tampered_txt,
        &fixture.txt_rrsigs,
        fixture.now,
    )
    .unwrap_err();
    assert!(matches!(err, SatsPathError::NetworkError(_)));

    // 3. Expired RRSIG fails closed
    let expired_now = fixture.now + 200_000;
    let err_exp = verify_dnssec_zone_chain(
        &fixture.trust_anchor,
        &fixture.chain,
        &fixture.txt_owner,
        &fixture.txt_records,
        &fixture.txt_rrsigs,
        expired_now,
    )
    .unwrap_err();
    assert!(matches!(err_exp, SatsPathError::NetworkError(_)));

    // 4. Unsigned delegation (missing DS record at child zone) fails closed with DnssecUnavailable
    let mut unsigned_chain = fixture.chain.clone();
    unsigned_chain[2].parent_ds_records.clear();
    let err_unsigned = verify_dnssec_zone_chain(
        &fixture.trust_anchor,
        &unsigned_chain,
        &fixture.txt_owner,
        &fixture.txt_records,
        &fixture.txt_rrsigs,
        fixture.now,
    )
    .unwrap_err();
    assert!(matches!(err_unsigned, SatsPathError::DnssecUnavailable));
}

#[tokio::test]
async fn typed_onchain_handoff_from_signed_signet_alias() {
    use bitcoin::{Address, CompressedPublicKey, Network};
    use satspath_core::sdk_handoff::{prepare_bip353_handoff_at, HandoffRail, HandoffRequest};

    let address = std::env::var("SATSPATH_SDK_SIGNET_ONCHAIN_ADDRESS").unwrap_or_else(|_| {
        let secp = bitcoin::secp256k1::SECP256K1;
        let key = bitcoin::secp256k1::SecretKey::from_slice(&[9; 32]).unwrap();
        let pubkey = bitcoin::secp256k1::PublicKey::from_secret_key(secp, &key);
        Address::p2wpkh(&CompressedPublicKey(pubkey), Network::Signet).to_string()
    });
    let uri = format!("bitcoin:{address}?amount=0.00021000");
    const NOW: u32 = 1_700_000_000;
    let fixture = SignedDnssecFixture::build_at(&uri, NOW);
    let resolver = HickoryDnssecTxtResolver::with_dns_handle_and_clock(
        InProcessAuthoritativeDnssecServer::from_fixture(&fixture),
        fixture.trust_anchor.clone(),
        || NOW,
    );
    let mut request = HandoffRequest {
        alias: "rodrigo@satspath.dev".into(),
        amount_sats: 21_000,
        network: Network::Signet,
        rail: HandoffRail::Onchain,
    };
    let now = i64::from(NOW);
    let resolution = resolve_bip353_with(&resolver, &request.alias, DnssecPolicy::Strict, now)
        .await
        .unwrap();
    let handoff = prepare_bip353_handoff_at(&request, &resolution, now).unwrap();
    assert_eq!(handoff.payment_uri, uri);
    let expiry = resolution.expires_at().unwrap();
    assert!(prepare_bip353_handoff_at(&request, &resolution, expiry).is_err());
    request.amount_sats += 1;
    assert!(prepare_bip353_handoff_at(&request, &resolution, now).is_err());
    request.amount_sats = 21_000;
    request.network = Network::Bitcoin;
    assert!(prepare_bip353_handoff_at(&request, &resolution, now).is_err());
}

#[tokio::test]
async fn silent_payment_only_handoff_from_signed_regtest_alias() {
    use bech32::ToBase32;

    let scan_key = bitcoin::secp256k1::PublicKey::from_secret_key(
        bitcoin::secp256k1::SECP256K1,
        &bitcoin::secp256k1::SecretKey::from_slice(&[2; 32]).unwrap(),
    );
    let spend_key = bitcoin::secp256k1::PublicKey::from_secret_key(
        bitcoin::secp256k1::SECP256K1,
        &bitcoin::secp256k1::SecretKey::from_slice(&[3; 32]).unwrap(),
    );
    let keys = [scan_key.serialize(), spend_key.serialize()].concat();
    let mut data = vec![bech32::u5::try_from_u8(0).unwrap()];
    data.extend(keys.to_base32());
    let address = bech32::encode("sprt", &data, bech32::Variant::Bech32m).unwrap();
    let uri = format!("bitcoin:?sp={address}&amount=0.00021001");
    const NOW: u32 = 1_700_000_000;
    let fixture = SignedDnssecFixture::build_at(&uri, NOW);
    let resolver = HickoryDnssecTxtResolver::with_dns_handle_and_clock(
        InProcessAuthoritativeDnssecServer::from_fixture(&fixture),
        fixture.trust_anchor.clone(),
        || NOW,
    );
    let mut resolution = resolve_bip353_with(
        &resolver,
        "₿rodrigo@satspath.dev",
        DnssecPolicy::Strict,
        i64::from(NOW),
    )
    .await
    .unwrap();
    let regtest = bitcoin::Network::Regtest;
    assert_eq!(
        resolution
            .silent_payment_address_at(21_001, regtest, i64::from(NOW))
            .unwrap(),
        address
    );
    assert!(resolution
        .silent_payment_address_at(21_000, regtest, i64::from(NOW))
        .is_err());
    assert!(resolution
        .silent_payment_address_at(21_001, bitcoin::Network::Bitcoin, i64::from(NOW))
        .is_err());
    assert!(resolution
        .onchain_address_at(21_001, regtest, i64::from(NOW))
        .is_err());
    resolution.bitcoin_uri = format!(
        "bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq?sp={address}&amount=0.00021001"
    );
    assert!(resolution
        .silent_payment_address_at(21_001, regtest, i64::from(NOW))
        .is_err());
    resolution.bitcoin_uri = uri;
    resolution.dnssec_validated = false;
    assert!(resolution
        .silent_payment_address_at(21_001, regtest, i64::from(NOW))
        .is_err());
}

/// Exercise Hickory validation against signed, bogus and unsigned fixture zones.
#[tokio::test]
async fn test_in_process_hickory_dnssec_valid_bogus_and_unsigned() {
    let uri = "bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
    const FIXED_TEST_TIME: u32 = 1_700_000_000;
    let fixture = SignedDnssecFixture::build_at(uri, FIXED_TEST_TIME);
    let server = InProcessAuthoritativeDnssecServer::from_fixture(&fixture);
    let resolver = HickoryDnssecTxtResolver::with_dns_handle_and_clock(
        server,
        fixture.trust_anchor.clone(),
        move || FIXED_TEST_TIME,
    );

    // 1. Valid DNSSEC-signed domain resolves and passes Strict mode
    let res = resolve_bip353_with(
        &resolver,
        "₿rodrigo@satspath.dev",
        DnssecPolicy::Strict,
        FIXED_TEST_TIME as i64,
    )
    .await
    .expect("valid signed domain in fixture must resolve in Strict mode");
    assert!(res.dnssec_validated);
    assert_eq!(res.bitcoin_uri, uri);
    let address = res
        .onchain_address_at(1, bitcoin::Network::Bitcoin, i64::from(FIXED_TEST_TIME))
        .unwrap();
    assert_eq!(format!("bitcoin:{address}"), uri);
    assert!(res
        .onchain_address_at(1, bitcoin::Network::Signet, i64::from(FIXED_TEST_TIME))
        .is_err());

    // 2. Bogus / tampered RRSIG domain fails closed
    let bogus_err = resolve_bip353_with(
        &resolver,
        "₿bogus@satspath.dev",
        DnssecPolicy::Strict,
        FIXED_TEST_TIME as i64,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(bogus_err, SatsPathError::NetworkError(ref msg) if msg.contains("DNSSEC validation failed")),
        "expected DNSSEC validation failure for bogus domain, got: {bogus_err:?}"
    );

    // 3. Unsigned domain specifically fails with DnssecUnavailable
    let unsigned_err = resolve_bip353_with(
        &resolver,
        "₿unsigned@satspath.dev",
        DnssecPolicy::Strict,
        FIXED_TEST_TIME as i64,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(unsigned_err, SatsPathError::DnssecUnavailable),
        "expected DnssecUnavailable for unsigned domain, got: {unsigned_err:?}"
    );

    // 4. Expired RRSIG domain fails closed under Strict mode
    let expired_fixture = SignedDnssecFixture::build_expired(uri, FIXED_TEST_TIME);
    let expired_err = expired_fixture.verify_at(FIXED_TEST_TIME).unwrap_err();
    assert!(
        matches!(expired_err, SatsPathError::NetworkError(ref msg) if msg.contains("DNSSEC") && (msg.contains("verification failed") || msg.contains("validation failed") || msg.contains("no valid RRSIG verified"))),
        "expected expired RRSIG to fail validation under Strict policy, got: {expired_err:?}"
    );

    // 5. Authenticated NSEC and NSEC3 negative responses (NXDomain and NODATA) produce AliasNotFound
    for alias in [
        "₿nsec-nxdomain@satspath.dev",
        "₿nsec-nodata@satspath.dev",
        "₿nsec3-nxdomain@satspath.dev",
        "₿nsec3-nodata@satspath.dev",
    ] {
        let neg_err = resolve_bip353_with(
            &resolver,
            alias,
            DnssecPolicy::Strict,
            FIXED_TEST_TIME as i64,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(neg_err, SatsPathError::AliasNotFound(_)),
            "expected AliasNotFound for authenticated negative DNSSEC proof on {alias}, got: {neg_err:?}"
        );
    }

    // 6. Unauthenticated NXDomain (missing NSEC/NSEC3) fails closed and never becomes AliasNotFound
    let unauth_neg_err = resolve_bip353_with(
        &resolver,
        "₿unauth-nxdomain@satspath.dev",
        DnssecPolicy::Strict,
        FIXED_TEST_TIME as i64,
    )
    .await
    .unwrap_err();
    assert!(
        !matches!(unauth_neg_err, SatsPathError::AliasNotFound(_)),
        "unauthenticated NXDomain must not return AliasNotFound, got: {unauth_neg_err:?}"
    );

    // 7. Signed CNAME redirection resolves to the target TXT record
    let cname_res = resolve_bip353_with(
        &resolver,
        "₿rodrigo-cname@satspath.dev",
        DnssecPolicy::Strict,
        FIXED_TEST_TIME as i64,
    )
    .await
    .expect("signed CNAME redirection must resolve target TXT in Strict mode");
    assert!(cname_res.dnssec_validated);
    assert_eq!(cname_res.bitcoin_uri, uri);

    // 8. Adversarial negative proofs (expired signatures, opt-out, and parent-zone proof) fail closed and never become AliasNotFound
    for adversarial_alias in [
        "₿nsec3-expired@satspath.dev",
        "₿nsec3-optout@satspath.dev",
        "₿parent-proof@satspath.dev",
    ] {
        let adv_err = resolve_bip353_with(
            &resolver,
            adversarial_alias,
            DnssecPolicy::Strict,
            FIXED_TEST_TIME as i64,
        )
        .await
        .unwrap_err();
        assert!(
            !matches!(adv_err, SatsPathError::AliasNotFound(_)),
            "adversarial negative proof for {adversarial_alias} must not return AliasNotFound, got: {adv_err:?}"
        );
    }
}

/// Accept authenticated profile pointers and reject instructions without a profile.
#[tokio::test]
async fn test_bip353_resolver_sp_profile_ownership_and_unauthenticated_fallback() {
    let mut server = mockito::Server::new_async().await;
    let kp = generate_identity_keypair();
    let pubkey_hex = hex::encode(kp.public_key.serialize());
    let onchain_addr = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";

    let profile = PaymentProfile {
        alias: "rodrigo@satspath.dev".to_string(),
        identity_pubkey: pubkey_hex,
        methods: vec![PaymentMethod::Onchain {
            label: "Primary".into(),
            network: BitcoinNetwork::Mainnet,
            address: Some(onchain_addr.to_string()),
            silent_payment_pubkey: None,
            pubkey_hint: None,
            descriptor_hint: None,
            address_list: Vec::new(),
        }],
        updated_at: 1_700_000_000,
        expires_at: None,
        sequence: Some(1),
        preferences: Vec::new(),
        nonce: None,
        rotation: None,
        method_verifications: Vec::new(),
        hybrid_pubkey: None,
        pqc_required: false,
        revoked: false,
        recovery_policy: None,
        recovery: None,
    };
    let signed = sign_profile(profile, &kp.secret_key).unwrap();
    let body = serde_json::to_string(&signed).unwrap();

    let mock = server
        .mock("GET", "/.well-known/satspath/rodrigo")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(body)
        .create_async()
        .await;

    let sp_profile_url = format!("{}/.well-known/satspath/rodrigo", server.url());
    let uri_with_profile = format!("bitcoin:{onchain_addr}?sp-profile={sp_profile_url}");

    let mut dns = MockDnsTxtResolver::new();
    dns.insert(
        "rodrigo.user._bitcoin-payment.satspath.dev",
        DnsTxtRecord {
            strings: vec![uri_with_profile],
            dnssec_validated: true,
            ttl_seconds: Some(600),
        },
    );
    // Default resolver (allow_private = false) rejects loopback / private sp-profile with SsrfViolation
    let continuity_ssrf = tempfile::tempdir().unwrap();
    let resolver_ssrf =
        Bip353Resolver::with_dns_resolver(Arc::new(dns.clone()), continuity_ssrf.path());
    let ssrf_err = resolver_ssrf
        .resolve_alias("₿rodrigo@satspath.dev")
        .await
        .unwrap_err();
    assert!(
        matches!(ssrf_err, SatsPathError::ValidationError(_)),
        "expected ValidationError for unconfigured private sp-profile, got: {ssrf_err:?}"
    );

    let continuity = tempfile::tempdir().unwrap();
    let resolver = Bip353Resolver::with_dns_resolver(Arc::new(dns), continuity.path())
        .with_allow_private_profile_url(true);
    let resolved_profile = resolver
        .resolve_alias("₿rodrigo@satspath.dev")
        .await
        .expect("sp-profile with valid signature and ownership must resolve");
    assert_eq!(resolved_profile.profile.alias, "rodrigo@satspath.dev");
    mock.assert_async().await;

    // With matching sp-profile-hash, resolution succeeds
    let profile_hash = satspath_core::signed_profile_hash(&signed).unwrap();
    let uri_with_matching_hash = format!(
        "bitcoin:{onchain_addr}?sp-profile={sp_profile_url}&sp-profile-hash={profile_hash}"
    );
    let mut dns_hash_match = MockDnsTxtResolver::new();
    dns_hash_match.insert(
        "rodrigo.user._bitcoin-payment.satspath.dev",
        DnsTxtRecord {
            strings: vec![uri_with_matching_hash],
            dnssec_validated: true,
            ttl_seconds: Some(600),
        },
    );
    let continuity_match = tempfile::tempdir().unwrap();
    let resolver_hash_match =
        Bip353Resolver::with_dns_resolver(Arc::new(dns_hash_match), continuity_match.path())
            .with_allow_private_profile_url(true);
    let res_hash = resolver_hash_match
        .resolve_alias("₿rodrigo@satspath.dev")
        .await
        .expect("matching sp-profile-hash must succeed");
    assert_eq!(res_hash.profile.alias, "rodrigo@satspath.dev");

    // With mismatched sp-profile-hash, resolution fails closed with OwnershipProofInvalid
    let mismatched_hash = "0000000000000000000000000000000000000000000000000000000000000000";
    let uri_with_mismatched_hash = format!(
        "bitcoin:{onchain_addr}?sp-profile={sp_profile_url}&sp-profile-hash={mismatched_hash}"
    );
    let mut dns_hash_mismatch = MockDnsTxtResolver::new();
    dns_hash_mismatch.insert(
        "rodrigo.user._bitcoin-payment.satspath.dev",
        DnsTxtRecord {
            strings: vec![uri_with_mismatched_hash],
            dnssec_validated: true,
            ttl_seconds: Some(600),
        },
    );
    let continuity_mismatch = tempfile::tempdir().unwrap();
    let resolver_hash_mismatch =
        Bip353Resolver::with_dns_resolver(Arc::new(dns_hash_mismatch), continuity_mismatch.path())
            .with_allow_private_profile_url(true);
    let mismatch_err = resolver_hash_mismatch
        .resolve_alias("₿rodrigo@satspath.dev")
        .await
        .unwrap_err();
    assert!(
        matches!(mismatch_err, SatsPathError::OwnershipProofInvalid(_)),
        "expected OwnershipProofInvalid for mismatched sp-profile-hash, got: {mismatch_err:?}"
    );

    // Without sp-profile pointer, resolve_alias must return Bip353Unauthenticated (never a synthetic profile)
    let mut dns_no_profile = MockDnsTxtResolver::new();
    dns_no_profile.insert(
        "rodrigo.user._bitcoin-payment.satspath.dev",
        DnsTxtRecord {
            strings: vec![format!("bitcoin:{onchain_addr}")],
            dnssec_validated: true,
            ttl_seconds: Some(600),
        },
    );
    let resolver_no_profile =
        Bip353Resolver::with_dns_resolver(Arc::new(dns_no_profile), continuity.path());
    let unauth_err = resolver_no_profile
        .resolve_alias("₿rodrigo@satspath.dev")
        .await
        .unwrap_err();
    assert!(matches!(unauth_err, SatsPathError::Bip353Unauthenticated));

    // ChainResolver must also surface Bip353Unauthenticated or AliasNotFound cleanly without synthetic keys
    let chain = ChainResolver::new().push(resolver_no_profile);
    assert!(chain.resolve_alias("₿rodrigo@satspath.dev").await.is_err());
}

/// Each signature window includes both endpoints and excludes adjacent seconds.
#[test]
fn signature_validity_window_boundaries() {
    let fixture = SignedDnssecFixture::build("bitcoin:?lno=offer");
    let inception = fixture.txt_rrsigs[0].sig_inception();
    let expiration = fixture.txt_rrsigs[0].sig_expiration();
    for now in [inception, fixture.now, expiration] {
        assert!(fixture.verify_at(now).is_ok(), "valid time: {now}");
    }
    for now in [inception - 1, expiration + 1] {
        assert!(matches!(
            fixture.verify_at(now),
            Err(SatsPathError::NetworkError(_))
        ));
    }
}

/// No zone may omit its DNSKEY RRset, self-signature, or authenticated delegation.
#[test]
fn missing_authentication_at_every_zone_fails_closed() {
    let mut fixture = SignedDnssecFixture::build("bitcoin:?lno=offer");
    let original = fixture.chain.clone();
    for zone in 0..original.len() {
        for component in ["dnskeys", "dnskey signatures", "ds", "ds signatures"] {
            if zone == 0 && component.starts_with("ds") {
                continue;
            }
            fixture.chain = original.clone();
            let link = &mut fixture.chain[zone];
            match component {
                "dnskeys" => link.dnskey_records.clear(),
                "dnskey signatures" => link.dnskey_rrsigs.clear(),
                "ds" => link.parent_ds_records.clear(),
                "ds signatures" => link.parent_ds_rrsigs.clear(),
                _ => unreachable!(),
            }
            assert!(
                matches!(
                    fixture.verify_at(fixture.now),
                    Err(SatsPathError::DnssecUnavailable)
                ),
                "zone {zone} missing {component} must fail closed"
            );
        }
    }
}

/// An empty chain or missing leaf data cannot authenticate a TXT answer.
#[test]
fn missing_chain_or_leaf_records_fails_closed() {
    for missing in ["chain", "records", "signatures"] {
        let mut fixture = SignedDnssecFixture::build("bitcoin:?lno=offer");
        match missing {
            "chain" => fixture.chain.clear(),
            "records" => fixture.txt_records.clear(),
            "signatures" => fixture.txt_rrsigs.clear(),
            _ => unreachable!(),
        }
        assert!(matches!(
            fixture.verify_at(fixture.now),
            Err(SatsPathError::DnssecUnavailable)
        ));
    }
}

/// A self-consistent chain is insufficient unless the root key is trusted.
#[test]
fn untrusted_root_is_rejected() {
    let mut fixture = SignedDnssecFixture::build("bitcoin:?lno=offer");
    fixture.trust_anchor = TrustAnchor::new();
    assert!(matches!(
        fixture.verify_at(fixture.now),
        Err(SatsPathError::NetworkError(message)) if message.contains("root DNSKEY")
    ));
}

/// A child key must match the authenticated DS before its self-signature is trusted.
#[test]
fn substituted_child_dnskey_is_rejected_at_each_delegation() {
    for zone in [1, 2] {
        let mut fixture = SignedDnssecFixture::build("bitcoin:?lno=offer");
        let replacement = SignedDnssecFixture::gen_ecdsa_keypair()
            .to_dnskey(Algorithm::ECDSAP256SHA256)
            .unwrap();
        fixture.chain[zone].dnskey_records[0]
            .set_data(Some(RData::DNSSEC(DNSSECRData::DNSKEY(replacement))));
        assert!(matches!(
            fixture.verify_at(fixture.now),
            Err(SatsPathError::NetworkError(message)) if message.contains("matches parent DS")
        ));
    }
}

/// A correctly signed DS RRset still fails if its digest does not cover the child key.
#[test]
fn authenticated_but_mismatched_ds_digest_is_rejected() {
    for zone in [1, 2] {
        let mut fixture = SignedDnssecFixture::build("bitcoin:?lno=offer");
        let record = &mut fixture.chain[zone].parent_ds_records[0];
        let Some(RData::DNSSEC(DNSSECRData::DS(ds))) = record.data() else {
            panic!("fixture must contain a DS record");
        };
        let mut digest = ds.digest().to_vec();
        digest[0] ^= 0xff;
        let wrong_ds = DS::new(ds.key_tag(), ds.algorithm(), ds.digest_type(), digest);
        record.set_data(Some(RData::DNSSEC(DNSSECRData::DS(wrong_ds))));

        let parent = &fixture.chain[zone - 1];
        let Some(RData::DNSSEC(DNSSECRData::DNSKEY(parent_key))) = parent.dnskey_records[0].data()
        else {
            panic!("fixture must contain a parent DNSKEY");
        };
        let child = &fixture.chain[zone];
        let (signature, _) = sign_rrset(
            &child.zone_name,
            &parent.zone_name,
            RecordType::DS,
            &child.parent_ds_records,
            &fixture.zone_keypairs[zone - 1],
            parent_key,
            fixture.now - 3600,
            fixture.now + 86400,
        );
        fixture.chain[zone].parent_ds_rrsigs = vec![signature];
        assert!(matches!(
            fixture.verify_at(fixture.now),
            Err(SatsPathError::NetworkError(message)) if message.contains("matches parent DS")
        ));
    }
}

/// Preserve metadata while corrupting the cryptographic proof itself.
fn corrupt_signature(sig: &RRSIG) -> RRSIG {
    let mut bytes = sig.sig().to_vec();
    bytes[0] ^= 0xff;
    RRSIG::new(
        sig.type_covered(),
        sig.algorithm(),
        sig.num_labels(),
        sig.original_ttl(),
        sig.sig_expiration(),
        sig.sig_inception(),
        sig.key_tag(),
        sig.signer_name().clone(),
        bytes,
    )
}

/// Corruption at any DNSKEY or DS link must not be masked by a valid leaf signature.
#[test]
fn corrupt_signatures_at_every_zone_fail_closed() {
    for zone in 0..3 {
        for delegation in [false, true] {
            if zone == 0 && delegation {
                continue;
            }
            let mut fixture = SignedDnssecFixture::build("bitcoin:?lno=offer");
            let signatures = if delegation {
                &mut fixture.chain[zone].parent_ds_rrsigs
            } else {
                &mut fixture.chain[zone].dnskey_rrsigs
            };
            signatures[0] = corrupt_signature(&signatures[0]);
            assert!(matches!(
                fixture.verify_at(fixture.now),
                Err(SatsPathError::NetworkError(_))
            ));
        }
    }
}

/// During rollover, a bad candidate must not hide another valid signature.
#[test]
fn valid_signature_after_invalid_candidate_is_accepted() {
    let mut fixture = SignedDnssecFixture::build("bitcoin:?lno=offer");
    for link in &mut fixture.chain {
        link.dnskey_rrsigs
            .insert(0, corrupt_signature(&link.dnskey_rrsigs[0]));
        if !link.parent_ds_rrsigs.is_empty() {
            link.parent_ds_rrsigs
                .insert(0, corrupt_signature(&link.parent_ds_rrsigs[0]));
        }
    }
    fixture
        .txt_rrsigs
        .insert(0, corrupt_signature(&fixture.txt_rrsigs[0]));
    assert!(fixture.verify_at(fixture.now).is_ok());
}

/// SHA-384 delegations must work as well as the fixture's default SHA-256 digests.
#[test]
fn sha384_delegations_preserve_txt_chunks_records_and_ttls() {
    let fixture = SignedDnssecFixture::build_txt_records(
        vec![
            TXT::new(vec!["bit".into(), "coin:?lno=".into(), "offer".into()]),
            TXT::new(vec!["unrelated TXT record".into()]),
        ],
        DigestType::SHA384,
    );
    let records = fixture.verify_at(fixture.now).unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].strings, ["bit", "coin:?lno=", "offer"]);
    assert_eq!(records[0].reconstruct(), "bitcoin:?lno=offer");
    assert_eq!(records[1].reconstruct(), "unrelated TXT record");
    assert!(records
        .iter()
        .all(|record| record.dnssec_validated && record.ttl_seconds == Some(1800)));
}

/// DNSSEC authentication does not make binary TXT data valid UTF-8.
#[test]
fn signed_non_utf8_txt_is_rejected() {
    let fixture = SignedDnssecFixture::build_txt_records(
        vec![TXT::from_bytes(vec![b"bitcoin:", &[0xff]])],
        DigestType::SHA256,
    );
    assert!(matches!(
        fixture.verify_at(fixture.now),
        Err(SatsPathError::Bip353(message)) if message.contains("UTF-8")
    ));
}

// ─── Optional Live Network DNSSEC Smoke Tests (Ignored in Offline CI) ───────────

/// Optionally verify a live signed domain against the bundled root anchors.
#[tokio::test]
#[ignore = "Live external network DNS test; run explicitly with -- --ignored"]
async fn test_live_dnssec_signed_domain() {
    let resolver = HickoryDnssecTxtResolver::new();
    let records = resolver
        .query_txt("cloudflare.com")
        .await
        .expect("cloudflare.com must pass local DNSSEC validation");
    assert!(!records.is_empty());
    assert!(records.iter().all(|r| r.dnssec_validated));
}

/// Optionally confirm a live bogus DNSSEC domain fails closed.
#[tokio::test]
#[ignore = "Live external network DNS test; run explicitly with -- --ignored"]
async fn test_live_dnssec_bogus_domain_fails_closed() {
    let resolver = HickoryDnssecTxtResolver::new();
    let res = resolver.query_txt("dnssec-failed.org").await;
    assert!(res.is_err());
}

/// Both independently implemented DNSSEC verifiers consume the same captured BIP-353 proof.
#[test]
fn shared_bip353_proof() {
    use hickory_resolver::proto::serialize::binary::{BinDecodable, BinDecoder};

    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../satspath-conformance/vectors/bip353-dnssec.json"
    ))
    .unwrap();
    let txt_name = Name::from_ascii(fixture["name"].as_str().unwrap()).unwrap();
    let proof = hex::decode(fixture["proof_hex"].as_str().unwrap()).unwrap();
    let mut decoder = BinDecoder::new(&proof);
    let mut records = Vec::new();
    while !decoder.is_empty() {
        records.push(Record::read(&mut decoder).unwrap());
    }

    let rrset = |name: &Name, record_type| {
        records
            .iter()
            .filter(|rr| rr.name() == name && rr.record_type() == record_type)
            .cloned()
            .collect::<Vec<_>>()
    };
    let signatures = |name: &Name, record_type| {
        records
            .iter()
            .filter(|rr| rr.name() == name)
            .filter_map(|rr| match rr.data() {
                Some(RData::DNSSEC(DNSSECRData::RRSIG(sig)))
                    if sig.type_covered() == record_type =>
                {
                    Some(sig.clone())
                }
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let chain: Vec<_> = [".", "com.", "mattcorallo.com."]
        .into_iter()
        .map(|zone| {
            let zone_name = Name::from_ascii(zone).unwrap();
            DnssecZoneLink {
                dnskey_records: rrset(&zone_name, RecordType::DNSKEY),
                dnskey_rrsigs: signatures(&zone_name, RecordType::DNSKEY),
                parent_ds_records: rrset(&zone_name, RecordType::DS),
                parent_ds_rrsigs: signatures(&zone_name, RecordType::DS),
                zone_name,
            }
        })
        .collect();
    let now = fixture["valid_from"].as_u64().unwrap().try_into().unwrap();
    let validated = verify_dnssec_zone_chain(
        &root_trust_anchors(),
        &chain,
        &txt_name,
        &rrset(&txt_name, RecordType::TXT),
        &signatures(&txt_name, RecordType::TXT),
        now,
    )
    .unwrap();
    let (_, uri) = satspath_core::bip353::validated_bitcoin_record(&validated).unwrap();
    assert_eq!(uri, fixture["uri"].as_str().unwrap());
}

const READINESS_ALIAS: &str = "rodrigo@satspath.dev";
const READINESS_TIME: u32 = 1_800_000_000;
const READINESS_ADDRESS: &str = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";

#[tokio::test]
async fn readiness_revoked_root_key_cannot_authenticate_a_chain() {
    let now = 1_700_000_000;
    let fixture = SignedDnssecFixture::build_with_root_status(
        vec![TXT::new(vec![
            "bitcoin:1BoatSLRHtKNngkdXEeobR76b53LETtpyT".into()
        ])],
        DigestType::SHA256,
        now,
        now - 60,
        now + 60,
        true,
    );
    assert!(verify_dnssec_zone_chain(
        &fixture.trust_anchor,
        &fixture.chain,
        &fixture.txt_owner,
        &fixture.txt_records,
        &fixture.txt_rrsigs,
        now,
    )
    .is_err());

    let resolver = HickoryDnssecTxtResolver::with_dns_handle_and_clock(
        InProcessAuthoritativeDnssecServer::from_fixture(&fixture),
        fixture.trust_anchor.clone(),
        move || now,
    );
    assert!(resolver
        .query_txt(&fixture.txt_owner.to_ascii())
        .await
        .is_err());
}

#[tokio::test]
async fn readiness_expired_positive_rrsig_is_rejected_on_the_native_path() {
    let uri = format!("bitcoin:{READINESS_ADDRESS}");
    let fixture = SignedDnssecFixture::build_expired(&uri, READINESS_TIME);
    let resolver = HickoryDnssecTxtResolver::with_dns_handle_and_clock(
        InProcessAuthoritativeDnssecServer::from_fixture(&fixture),
        fixture.trust_anchor.clone(),
        || READINESS_TIME,
    );
    assert!(resolve_bip353_with(
        &resolver,
        READINESS_ALIAS,
        DnssecPolicy::Strict,
        i64::from(READINESS_TIME),
    )
    .await
    .is_err());
}

#[tokio::test]
async fn readiness_leaf_signature_limits_the_dns_handoff_ttl() {
    let fixture =
        SignedDnssecFixture::build_at(&format!("bitcoin:{READINESS_ADDRESS}"), READINESS_TIME);
    let now = fixture.txt_rrsigs[0].sig_expiration() - 1;
    let resolver = HickoryDnssecTxtResolver::with_dns_handle_and_clock(
        InProcessAuthoritativeDnssecServer::from_fixture(&fixture),
        fixture.trust_anchor.clone(),
        move || now,
    );
    let resolution = resolve_bip353_with(
        &resolver,
        READINESS_ALIAS,
        DnssecPolicy::Strict,
        i64::from(now),
    )
    .await
    .unwrap();
    assert_eq!(resolution.ttl_seconds, Some(1));
    assert!(resolution
        .require_fresh_dnssec_at(i64::from(now) + 1)
        .is_err());
}

#[tokio::test]
async fn readiness_two_signed_payment_records_are_order_independently_ambiguous() {
    let original = TXT::new(vec![format!("bitcoin:{READINESS_ADDRESS}")]);
    let key = bitcoin::secp256k1::SecretKey::from_slice(&[9; 32]).unwrap();
    let pubkey =
        bitcoin::secp256k1::PublicKey::from_secret_key(bitcoin::secp256k1::SECP256K1, &key);
    let other = bitcoin::Address::p2wpkh(
        &bitcoin::CompressedPublicKey(pubkey),
        bitcoin::Network::Bitcoin,
    );
    let other = TXT::new(vec![format!("bitcoin:{other}")]);
    for txt in [
        vec![original.clone(), other.clone()],
        vec![other.clone(), original.clone()],
    ] {
        let fixture =
            SignedDnssecFixture::build_txt_records_at(txt, DigestType::SHA256, READINESS_TIME);
        let resolver = HickoryDnssecTxtResolver::with_dns_handle_and_clock(
            InProcessAuthoritativeDnssecServer::from_fixture(&fixture),
            fixture.trust_anchor.clone(),
            || READINESS_TIME,
        );
        let error = resolve_bip353_with(
            &resolver,
            READINESS_ALIAS,
            DnssecPolicy::Strict,
            i64::from(READINESS_TIME),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, SatsPathError::Bip353(ref reason) if reason.contains("multiple bitcoin: TXT"))
        );
    }
}

#[tokio::test]
async fn readiness_signed_cname_chain_bounds_hops_and_proof_ttl() {
    let uri = format!("bitcoin:{READINESS_ADDRESS}");
    let fixture = SignedDnssecFixture::build_at(&uri, READINESS_TIME);
    let zone = &fixture.chain[2];
    let Some(RData::DNSSEC(DNSSECRData::DNSKEY(key))) = zone.dnskey_records[0].data() else {
        panic!("fixture missing zone key");
    };
    let names: Vec<Name> = (0..18)
        .map(|i| {
            Name::from_ascii(format!("redirect-{i}.user._bitcoin-payment.satspath.dev.")).unwrap()
        })
        .collect();
    for (hops, cycle) in [(16, false), (17, false), (4, true)] {
        let mut server = InProcessAuthoritativeDnssecServer::from_fixture(&fixture);
        let mut records = fixture.txt_records.clone();
        records.extend(fixture.txt_rrsig_records.clone());
        for i in 0..hops {
            let target = if i + 1 < hops {
                names[i + 1].clone()
            } else if cycle {
                names[0].clone()
            } else {
                fixture.txt_owner.clone()
            };
            let cname = Record::from_rdata(
                names[i].clone(),
                if i == 1 { 7 } else { 120 },
                RData::CNAME(CNAME(target)),
            );
            let (_, signature) = sign_rrset(
                &names[i],
                &zone.zone_name,
                RecordType::CNAME,
                std::slice::from_ref(&cname),
                &fixture.zone_keypairs[2],
                key,
                fixture.txt_rrsigs[0].sig_inception(),
                fixture.txt_rrsigs[0].sig_expiration(),
            );
            records.extend([cname, signature]);
        }
        Arc::make_mut(&mut server.records).push((names[0].clone(), RecordType::TXT, records));
        let resolver = HickoryDnssecTxtResolver::with_dns_handle_and_clock(
            server,
            fixture.trust_anchor.clone(),
            || READINESS_TIME,
        );
        let now = i64::from(READINESS_TIME);
        let result = resolve_bip353_with(
            &resolver,
            "redirect-0@satspath.dev",
            DnssecPolicy::Strict,
            now,
        )
        .await;
        if hops == 16 {
            let accepted = result.unwrap();
            assert_eq!(accepted.bitcoin_uri, uri);
            assert_eq!(accepted.ttl_seconds, Some(7));
            assert!(accepted.require_fresh_dnssec_at(now + 6).is_ok());
            assert!(accepted.require_fresh_dnssec_at(now + 7).is_err());
        } else {
            assert!(result.is_err(), "unsupported CNAME chain accepted");
        }
    }
}

#[tokio::test]
async fn readiness_udp_truncation_uses_tcp_and_dns_transport_errors_fail_closed() {
    use hickory_resolver::config::{NameServerConfig, Protocol, ResolverOpts};
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, UdpSocket},
        time::timeout,
    };

    let uri = format!("bitcoin:{READINESS_ADDRESS}?label={}", "a".repeat(768));
    let chunks = uri
        .as_bytes()
        .chunks(255)
        .map(|part| String::from_utf8(part.to_vec()).unwrap())
        .collect();
    let fixture = SignedDnssecFixture::build_txt_records_at(
        vec![TXT::new(chunks)],
        DigestType::SHA256,
        READINESS_TIME,
    );
    let server = InProcessAuthoritativeDnssecServer::from_fixture(&fixture);
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(endpoint).await.unwrap();
    let truncated = Arc::new(AtomicUsize::new(0));
    let tcp_txt = Arc::new(AtomicUsize::new(0));
    let udp_task = {
        let server = server.clone();
        let owner = fixture.txt_owner.clone();
        let truncated = Arc::clone(&truncated);
        tokio::spawn(async move {
            let mut buffer = [0; 4096];
            loop {
                let (len, peer) = udp.recv_from(&mut buffer).await.unwrap();
                let request = Message::from_vec(&buffer[..len]).unwrap();
                let name = request.queries()[0].name();
                if name.to_ascii().starts_with("no-answer.") {
                    continue;
                }
                let mut response = server.answer(&request);
                if name == &owner && request.queries()[0].query_type() == RecordType::TXT {
                    response.set_truncated(true).answers_mut().clear();
                    truncated.fetch_add(1, Ordering::Relaxed);
                } else if name.to_ascii().starts_with("servfail.") {
                    response.set_response_code(ResponseCode::ServFail);
                }
                // Even if a recursive resolver sets AD, DNSSEC must be verified locally.
                response.set_authentic_data(true);
                udp.send_to(&response.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        })
    };
    let tcp_task = {
        let tcp_txt = Arc::clone(&tcp_txt);
        let owner = fixture.txt_owner.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                let server = server.clone();
                let owner = owner.clone();
                let tcp_txt = Arc::clone(&tcp_txt);
                tokio::spawn(async move {
                    while let Ok(len) = stream.read_u16().await {
                        let mut buffer = vec![0; usize::from(len)];
                        stream.read_exact(&mut buffer).await.unwrap();
                        let request = Message::from_vec(&buffer).unwrap();
                        let name = request.queries()[0].name();
                        if name.to_ascii().starts_with("no-answer.") {
                            continue;
                        }
                        let mut response = server.answer(&request);
                        if name == &owner && request.queries()[0].query_type() == RecordType::TXT {
                            tcp_txt.fetch_add(1, Ordering::Relaxed);
                            let signatures: Vec<_> = response
                                .answers_mut()
                                .extract_if(.., |record| record.record_type() == RecordType::RRSIG)
                                .collect();
                            assert!(!signatures.is_empty());
                            for signature in signatures {
                                response.add_additional(signature);
                            }
                        } else if name.to_ascii().starts_with("servfail.") {
                            response.set_response_code(ResponseCode::ServFail);
                        }
                        let bytes = response.set_authentic_data(true).to_vec().unwrap();
                        stream
                            .write_u16(bytes.len().try_into().unwrap())
                            .await
                            .unwrap();
                        stream.write_all(&bytes).await.unwrap();
                    }
                });
            }
        })
    };
    let mut opts = ResolverOpts::default();
    opts.timeout = Duration::from_millis(400);
    opts.attempts = 1;
    opts.validate = true;
    let servers =
        [Protocol::Udp, Protocol::Tcp].map(|protocol| NameServerConfig::new(endpoint, protocol));
    let now = fixture.txt_rrsigs[0].sig_expiration() - 1;
    let transport = DnssecResponseTransport::new(&servers, opts);
    let resolver = HickoryDnssecTxtResolver::with_dns_handle_and_clock(
        transport,
        fixture.trust_anchor,
        move || now,
    );
    let query = |alias| {
        timeout(
            Duration::from_secs(4),
            resolve_bip353_with(&resolver, alias, DnssecPolicy::Strict, i64::from(now)),
        )
    };
    let accepted = query(READINESS_ALIAS).await.unwrap().unwrap();
    assert_eq!(accepted.bitcoin_uri, uri);
    assert_eq!(accepted.ttl_seconds, Some(1));
    assert!(accepted
        .require_fresh_dnssec_at(i64::from(now) + 1)
        .is_err());
    assert!(truncated.load(Ordering::Relaxed) > 0);
    assert!(tcp_txt.load(Ordering::Relaxed) > 0);
    let signed_absence = query("nsec-nxdomain@satspath.dev").await.unwrap();
    assert!(
        matches!(signed_absence, Err(SatsPathError::AliasNotFound(_))),
        "{signed_absence:?}"
    );
    for name in [
        "unsigned@satspath.dev",
        "servfail@satspath.dev",
        "no-answer@satspath.dev",
    ] {
        let rejected = query(name).await.unwrap();
        assert!(
            rejected.is_err() && !matches!(rejected, Err(SatsPathError::AliasNotFound(_))),
            "{name}"
        );
    }
    udp_task.abort();
    tcp_task.abort();
}

#[tokio::test]
async fn dot_conceals_the_question_on_the_wire_and_requeries_after_expiry() {
    use hickory_resolver::config::{NameServerConfig, Protocol, ResolverOpts, TlsClientConfig};
    use std::sync::{
        atomic::{AtomicU32, AtomicUsize, Ordering},
        Mutex,
    };
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };
    use tokio_rustls::{
        rustls::{crypto::ring, pki_types::PrivatePkcs8KeyDer, ServerConfig},
        TlsAcceptor,
    };

    let dns_host = "fixture-dns.example";
    let cert = rcgen::generate_simple_self_signed(vec![dns_host.into()]).unwrap();
    let certificate = cert.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    #[allow(deprecated, reason = "the fixture uses the ring test provider")]
    let provider = Arc::new(ring::default_provider());
    let acceptor = TlsAcceptor::from(Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key.into())
            .unwrap(),
    ));
    let fixture =
        SignedDnssecFixture::build_at(&format!("bitcoin:{READINESS_ADDRESS}"), READINESS_TIME);
    let dns_server = InProcessAuthoritativeDnssecServer::from_fixture(&fixture);
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let wire = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wire_addr = wire.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let observer = Arc::clone(&captured);
    let wire_task = tokio::spawn(async move {
        while let Ok((inbound, _)) = wire.accept().await {
            let observer = Arc::clone(&observer);
            tokio::spawn(async move {
                let outbound = TcpStream::connect(upstream_addr).await.unwrap();
                let (mut client_reader, mut client_writer) = inbound.into_split();
                let (mut server_reader, mut server_writer) = outbound.into_split();
                let record_client_bytes = async {
                    let mut chunk = [0; 4096];
                    while let Ok(n) = client_reader.read(&mut chunk).await {
                        if n == 0 {
                            break;
                        }
                        observer.lock().unwrap().extend_from_slice(&chunk[..n]);
                        if server_writer.write_all(&chunk[..n]).await.is_err() {
                            break;
                        }
                    }
                };
                tokio::select! {
                    _ = record_client_bytes => {},
                    _ = tokio::io::copy(&mut server_reader, &mut client_writer) => {},
                }
            });
        }
    });

    let txt_queries = Arc::new(AtomicUsize::new(0));
    let observed_queries = Arc::clone(&txt_queries);
    let owner = fixture.txt_owner.clone();
    let owner_label = owner.to_ascii();
    let tls_task = tokio::spawn(async move {
        while let Ok((stream, _)) = upstream.accept().await {
            let acceptor = acceptor.clone();
            let dns_server = dns_server.clone();
            let owner = owner.clone();
            let observed_queries = Arc::clone(&observed_queries);
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                while let Ok(len) = stream.read_u16().await {
                    let mut buffer = vec![0; usize::from(len)];
                    stream.read_exact(&mut buffer).await.unwrap();
                    let request = Message::from_vec(&buffer).unwrap();
                    let question = &request.queries()[0];
                    if question.name() == &owner && question.query_type() == RecordType::TXT {
                        observed_queries.fetch_add(1, Ordering::Relaxed);
                    }
                    let response = dns_server.answer(&request).to_vec().unwrap();
                    stream
                        .write_u16(response.len().try_into().unwrap())
                        .await
                        .unwrap();
                    stream.write_all(&response).await.unwrap();
                }
            });
        }
    });

    let mut roots = rustls_legacy::RootCertStore::empty();
    roots
        .add(&rustls_legacy::Certificate(certificate.to_vec()))
        .unwrap();
    let client = rustls_legacy::ClientConfig::builder()
        .with_safe_defaults()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut opts = ResolverOpts::default();
    opts.timeout = Duration::from_secs(1);
    let mut server = NameServerConfig::new(wire_addr, Protocol::Tls);
    server.tls_dns_name = Some(dns_host.into());
    server.tls_config = Some(TlsClientConfig(Arc::new(client)));

    let clock = Arc::new(AtomicU32::new(READINESS_TIME));
    let resolver_clock = Arc::clone(&clock);
    let resolver = HickoryDnssecTxtResolver::with_dns_handle_and_clock(
        DnssecResponseTransport::new(&[server.clone()], opts.clone()),
        fixture.trust_anchor.clone(),
        move || resolver_clock.load(Ordering::Relaxed),
    );
    let resolve_at =
        |now| resolve_bip353_with(&resolver, READINESS_ALIAS, DnssecPolicy::Strict, now);
    let first = timeout(
        Duration::from_secs(5),
        resolve_at(i64::from(READINESS_TIME)),
    )
    .await
    .unwrap()
    .unwrap();
    let expiry = first.expires_at().unwrap();
    assert!(first.require_fresh_dnssec_at(expiry).is_err());
    assert_eq!(txt_queries.load(Ordering::Relaxed), 1);
    clock.store(u32::try_from(expiry).unwrap(), Ordering::Relaxed);
    let refreshed = timeout(Duration::from_secs(5), resolve_at(expiry))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(refreshed.bitcoin_uri, first.bitcoin_uri);
    assert!(refreshed.require_fresh_dnssec_at(expiry).is_ok());
    assert_eq!(txt_queries.load(Ordering::Relaxed), 2);

    server.tls_dns_name = Some("wrong-name.example".into());
    let resolver = HickoryDnssecTxtResolver::with_dns_handle_and_clock(
        DnssecResponseTransport::new(&[server], opts),
        fixture.trust_anchor,
        || READINESS_TIME,
    );
    assert!(
        timeout(Duration::from_secs(5), resolver.query_txt(&owner_label))
            .await
            .unwrap()
            .is_err()
    );
    assert_eq!(txt_queries.load(Ordering::Relaxed), 2);

    let bytes = captured.lock().unwrap();
    assert_eq!(
        &bytes[..3],
        &[0x16, 0x03, 0x01],
        "expected a TLS ClientHello on the wire"
    );
    let plaintext_question = b"\x07rodrigo\x04user\x10_bitcoin-payment";
    assert!(!bytes
        .windows(plaintext_question.len())
        .any(|part| part == plaintext_question));

    wire_task.abort();
    tls_task.abort();
}

#[tokio::test]
async fn payment_request_profile_requires_valid_dnssec_and_current_signed_profile() {
    let now = chrono::Utc::now().timestamp() as u32;
    let kp = generate_identity_keypair();
    let mut profile: PaymentProfile = serde_json::from_value(serde_json::json!({
        "alias": "rodrigo@satspath.dev",
        "identity_pubkey": kp.public_key.to_string(),
        "updated_at": now - 60,
        "expires_at": now + 600,
        "methods": []
    }))
    .unwrap();
    let mut server = mockito::Server::new_async().await;
    let signed = sign_profile(profile.clone(), &kp.secret_key).unwrap();
    let valid = server
        .mock("GET", "/valid")
        .with_body(serde_json::to_string(&signed).unwrap())
        .create_async()
        .await;
    profile.expires_at = Some(i64::from(now) - 10);
    let expired = sign_profile(profile, &kp.secret_key).unwrap();
    let expired_mock = server
        .mock("GET", "/expired")
        .with_body(serde_json::to_string(&expired).unwrap())
        .create_async()
        .await;
    for (path, dns_expired) in [("valid", false), ("valid", true), ("expired", false)] {
        let profile_url = format!("{}/{path}", server.url());
        let uri = format!("bitcoin:?sp-profile={profile_url}");
        let fixture = if dns_expired {
            SignedDnssecFixture::build_expired(&uri, now)
        } else {
            SignedDnssecFixture::build_at(&uri, now)
        };
        let dns = HickoryDnssecTxtResolver::with_dns_handle_and_clock(
            InProcessAuthoritativeDnssecServer::from_fixture(&fixture),
            fixture.trust_anchor.clone(),
            move || now,
        );
        let home = tempfile::tempdir().unwrap();
        let resolver = Bip353Resolver::with_dns_resolver(Arc::new(dns), home.path())
            .with_allow_private_profile_url(true);
        let result = resolver
            .resolve_profile_with_dns_expiry("rodrigo@satspath.dev")
            .await;
        if dns_expired {
            assert!(result.is_err());
        } else if path == "expired" {
            assert!(result.unwrap_err().to_string().contains("expired"));
        } else {
            let (profile, dns_expiry) = result.unwrap();
            assert_eq!(
                profile.profile.identity_pubkey,
                signed.profile.identity_pubkey
            );
            assert!(dns_expiry > u64::from(now));
        }
    }
    valid.assert_async().await;
    expired_mock.assert_async().await;
}
