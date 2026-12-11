//! Browser BIP-353 discovery using locally verified RFC 9102 proofs.

use dnssec_prover::{
    query::{ProofBuilder, ProofBuildingError, QueryBuf},
    rr::{Name, RR, TXT_TYPE},
    ser::parse_rr_stream,
    validation::verify_rr_stream,
};
use js_sys::{Reflect, Uint8Array};
use satspath_core::{
    bip353::validated_bitcoin_record,
    parse_bip353_name,
    sdk_handoff::{prepare_bip353_handoff_at, HandoffRail, HandoffRequest},
    Bip353Resolution, DnsTxtRecord,
};
use serde::Serialize;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    AbortSignal, Headers, Request, RequestCredentials, RequestInit, RequestMode, RequestRedirect,
    Response,
};

const PROVIDERS: [&str; 2] = [
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/dns-query",
];
const DNS_WIRE_TYPE: &str = "application/dns-message";
const MAX_PACKET_BYTES: usize = u16::MAX as usize;
const MAX_PROOF_BYTES: usize = 256 * 1024;
const LOOKUP_TIMEOUT_MS: u32 = 12_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Bip353Error {
    InvalidName,
    DnssecUnsigned,
    DnssecBogus,
    DnssecDisagreement,
    DnsUnavailable,
    NoPaymentInstruction,
}

impl From<ProofBuildingError> for Bip353Error {
    fn from(error: ProofBuildingError) -> Self {
        match error {
            ProofBuildingError::Unauthenticated => Self::DnssecUnsigned,
            ProofBuildingError::NoSuchName => Self::NoPaymentInstruction,
            _ => Self::DnssecBogus,
        }
    }
}

#[derive(Default)]
#[wasm_bindgen]
pub struct Bip353Resolver;

#[wasm_bindgen(typescript_custom_section)]
const BIP353_HANDOFF_TYPES: &str = r#"
export type Bip353HandoffRail = "onchain" | "silent_payment";
export type Bip353HandoffNetwork = "bitcoin" | "testnet" | "testnet4" | "signet" | "regtest";

export interface Bip353HandoffRequest {
    alias: string;
    amount_sats: number;
    network: Bip353HandoffNetwork;
    rail: Bip353HandoffRail;
}

export interface Bip353Handoff extends Bip353HandoffRequest {
    payment_uri: string;
    proof: { source: "dnssec"; dns_name: string; expires_at: number };
}

"#;

#[cfg(feature = "signed-profile-handoff")]
#[wasm_bindgen(typescript_custom_section)]
const EXTENDED_HANDOFF_TYPES: &str = r#"
export interface ArkHandoffRequest {
    alias: string;
    amount_sats: number;
    network: "testnet" | "signet" | "regtest" | "mutinynet";
    rail: "ark";
}
export interface ArkHandoff extends ArkHandoffRequest {
    payment_uri: string;
    proof: { source: "dnssec"; dns_name: string; expires_at: number };
}
export interface Bolt12HandoffRequest {
    alias: string;
    amount_sats: number;
    network: "testnet" | "signet" | "regtest";
    rail: "bolt12";
}
export interface Bolt12Handoff extends Bolt12HandoffRequest {
    payment_uri: string;
    proof: { source: "dnssec"; dns_name: string; expires_at: number };
}
"#;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(typescript_type = "Bip353HandoffRequest")]
    pub type JsBip353HandoffRequest;
    #[wasm_bindgen(typescript_type = "Bip353Handoff")]
    pub type JsBip353Handoff;
}

#[cfg(feature = "signed-profile-handoff")]
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(typescript_type = "ArkHandoffRequest")]
    pub type JsArkHandoffRequest;
    #[wasm_bindgen(typescript_type = "ArkHandoff")]
    pub type JsArkHandoff;

    #[wasm_bindgen(typescript_type = "Bolt12HandoffRequest")]
    pub type JsBolt12HandoffRequest;
    #[wasm_bindgen(typescript_type = "Bolt12Handoff")]
    pub type JsBolt12Handoff;
}

#[wasm_bindgen]
impl Bip353Resolver {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self
    }

    /// Return a JSON Bip353Resolution, or reject with an object containing an error code.
    pub async fn resolve_alias_async(&self, alias: &str) -> Result<String, JsValue> {
        let resolution = resolve(alias)
            .await
            .map_err(|code| bip353_error(&format!("{code:?}"), None))?;
        serde_json::to_string(&resolution).map_err(|error| error.to_string().into())
    }

    /// Resolve the name and return a typed, amount-bound DNSSEC handoff.
    pub async fn prepare_handoff_async(
        &self,
        request: JsBip353HandoffRequest,
    ) -> Result<JsBip353Handoff, JsValue> {
        let request = decode_handoff_request(request.as_ref())?;
        if !matches!(
            request.rail,
            HandoffRail::Onchain | HandoffRail::SilentPayment
        ) {
            return Err(bip353_error("UnsupportedRail", None));
        }
        satspath_core::validation::validate_amount_sats(request.amount_sats)
            .map_err(|error| bip353_error("InvalidRequest", Some(&error.to_string())))?;
        let resolution = resolve(&request.alias)
            .await
            .map_err(|code| bip353_error(&format!("{code:?}"), None))?;
        let handoff =
            prepare_bip353_handoff_at(&request, &resolution, crate::handoff::current_time())
                .map_err(|error| bip353_error("HandoffRejected", Some(&error.to_string())))?;
        let output = serde_json::to_string(&handoff).map_err(|error| error.to_string())?;
        Ok(js_sys::JSON::parse(&output)?.unchecked_into())
    }

    /// Resolve an Ark address and bind it to a caller-configured ASP and operator pin.
    #[cfg(all(feature = "signed-profile-handoff", feature = "ark"))]
    pub async fn prepare_ark_handoff_async(
        &self,
        request: JsArkHandoffRequest,
        asp_base_url: &str,
        operator_pin: &str,
    ) -> Result<JsArkHandoff, JsValue> {
        use satspath_core::{
            sdk_ark::{self, ArkAspDiscovery, ArkNetwork},
            validation::validate_compressed_pubkey,
        };
        let request: HandoffRequest<ArkNetwork> = decode_request(request.as_ref())?;
        sdk_ark::validate_request(&request).map_err(|error| invalid_request(&error.to_string()))?;
        validate_compressed_pubkey(operator_pin)
            .map_err(|error| invalid_request(&error.to_string()))?;
        let pin = operator_pin
            .parse()
            .map_err(|_| invalid_request("invalid ASP operator key"))?;
        let endpoint = ark_info_endpoint(asp_base_url).map_err(|error| invalid_request(&error))?;
        let resolution = resolve(&request.alias)
            .await
            .map_err(|code| bip353_error(&format!("{code:?}"), None))?;
        let response = crate::resolver::fetch_public_response(&endpoint, "Ark ASP")
            .await
            .map_err(|error| bip353_error("ArkDiscoveryFailed", Some(&error)))?;
        if !response.ok() {
            return Err(bip353_error("ArkDiscoveryFailed", None));
        }
        let body = crate::browser_fetch::read_limited(&response, 64 * 1024)
            .await
            .map_err(|error| bip353_error("ArkDiscoveryFailed", Some(&error)))?;
        let discovery = ArkAspDiscovery::from_arkd_json(&body)
            .map_err(|_| bip353_error("ArkDiscoveryFailed", Some("invalid ASP discovery")))?;
        let handoff = sdk_ark::prepare_ark_dns_handoff_at(
            &request,
            &resolution,
            &discovery,
            pin,
            crate::handoff::current_time(),
        )
        .map_err(|error| rejected(&error.to_string()))?;
        Ok(to_js_handoff(&handoff)?.unchecked_into())
    }

    /// Deliver a standard test-network BOLT12 invoice via a configured gateway.
    #[cfg(all(feature = "signed-profile-handoff", feature = "bolt12"))]
    pub async fn prepare_bolt12_handoff_async(
        &self,
        request: JsBolt12HandoffRequest,
        gateway_base_url: &str,
    ) -> Result<JsBolt12Handoff, JsValue> {
        use satspath_core::{bolt12::parse_bolt12_invoice, sdk_bolt12};
        let request = decode_handoff_request(request.as_ref())?;
        if request.rail != HandoffRail::Bolt12 {
            return Err(bip353_error("UnsupportedRail", None));
        }
        sdk_bolt12::test_chain(request.network)
            .map_err(|error| invalid_request(&error.to_string()))?;
        satspath_core::validation::validate_amount_sats(request.amount_sats)
            .map_err(|error| invalid_request(&error.to_string()))?;
        let resolution = resolve(&request.alias)
            .await
            .map_err(|code| bip353_error(&format!("{code:?}"), None))?;
        let offer = sdk_bolt12::checked_offer(
            &resolution,
            request.amount_sats,
            request.network,
            crate::handoff::current_time(),
        )
        .map_err(|error| rejected(&error.to_string()))?;
        let invoice = crate::bolt12::fetch_bolt12_invoice(
            &offer.offer,
            request.amount_sats,
            gateway_base_url,
        )
        .await
        .map_err(|error| bip353_error("Bolt12GatewayFailed", Some(&error)))?;
        let invoice =
            parse_bolt12_invoice(&invoice).map_err(|error| rejected(&error.to_string()))?;
        let handoff = sdk_bolt12::prepare_bolt12_dns_handoff_at(
            &resolution,
            &invoice,
            request.amount_sats,
            request.network,
            crate::handoff::current_time(),
        )
        .and_then(|handoff| handoff.into_prepared())
        .map_err(|error| rejected(&error.to_string()))?;
        Ok(to_js_handoff(&handoff)?.unchecked_into())
    }
}

pub(crate) fn decode_handoff_request(request: &JsValue) -> Result<HandoffRequest, JsValue> {
    decode_request(request)
}

fn decode_request<T: serde::de::DeserializeOwned>(request: &JsValue) -> Result<T, JsValue> {
    let json =
        js_sys::JSON::stringify(request).map_err(|_| bip353_error("InvalidRequest", None))?;
    serde_json::from_str(
        &json
            .as_string()
            .ok_or_else(|| bip353_error("InvalidRequest", None))?,
    )
    .map_err(|error| bip353_error("InvalidRequest", Some(&error.to_string())))
}

#[cfg(all(feature = "signed-profile-handoff", feature = "ark"))]
fn ark_info_endpoint(base: &str) -> Result<url::Url, String> {
    satspath_core::ark::validate_ark_server_url(base).map_err(|error| error.to_string())?;
    crate::ssrf::validate_url(base)?;
    let mut endpoint = url::Url::parse(base).map_err(|_| "invalid ASP URL")?;
    if endpoint.query().is_some() {
        return Err("ASP base URL must not contain a query".into());
    }
    endpoint
        .path_segments_mut()
        .map_err(|_| "invalid ASP base URL")?
        .pop_if_empty()
        .extend(["v1", "info"]);
    Ok(endpoint)
}

#[cfg(all(
    feature = "signed-profile-handoff",
    any(feature = "ark", feature = "bolt12")
))]
fn invalid_request(message: &str) -> JsValue {
    bip353_error("InvalidRequest", Some(message))
}

#[cfg(all(
    feature = "signed-profile-handoff",
    any(feature = "ark", feature = "bolt12")
))]
fn rejected(message: &str) -> JsValue {
    bip353_error("HandoffRejected", Some(message))
}

#[cfg(all(
    feature = "signed-profile-handoff",
    any(feature = "ark", feature = "bolt12")
))]
fn to_js_handoff(handoff: &impl Serialize) -> Result<JsValue, JsValue> {
    let output =
        serde_json::to_string(handoff).map_err(|_| rejected("handoff serialization failed"))?;
    js_sys::JSON::parse(&output)
}

pub(crate) fn bip353_error(code: &str, message: Option<&str>) -> JsValue {
    let error = js_sys::Object::new();
    let _ = Reflect::set(&error, &"code".into(), &code.into());
    if let Some(message) = message {
        let _ = Reflect::set(&error, &"message".into(), &message.into());
    }
    error.into()
}

async fn resolve(alias: &str) -> Result<Bip353Resolution, Bip353Error> {
    let mut parsed = parse_bip353_name(alias).map_err(|_| Bip353Error::InvalidName)?;
    parsed.dns_name.make_ascii_lowercase();
    let name: Name = format!("{}.", parsed.dns_name)
        .try_into()
        .map_err(|_| Bip353Error::InvalidName)?;
    let first = query_provider(PROVIDERS[0], &name).await;
    let second = query_provider(PROVIDERS[1], &name).await;
    let now = crate::handoff::current_time();
    let (bitcoin_uri, ttl) = consensus(
        first.and_then(|(proof, ttl)| checked_instruction(&proof, &name, ttl, now)),
        second.and_then(|(proof, ttl)| checked_instruction(&proof, &name, ttl, now)),
    )?;
    Ok(Bip353Resolution {
        name: parsed,
        bitcoin_uri,
        dnssec_validated: true,
        ttl_seconds: Some(ttl),
        resolved_at: now,
        warnings: Vec::new(),
    })
}

fn consensus(
    first: Result<(String, u32), Bip353Error>,
    second: Result<(String, u32), Bip353Error>,
) -> Result<(String, u32), Bip353Error> {
    match (first, second) {
        (Ok((uri, a)), Ok((other, b))) if uri == other => Ok((uri, a.min(b))),
        (Ok(_), Ok(_)) => Err(Bip353Error::DnssecDisagreement),
        (Ok(_), Err(Bip353Error::NoPaymentInstruction))
        | (Err(Bip353Error::NoPaymentInstruction), Ok(_)) => Err(Bip353Error::DnssecDisagreement),
        (Err(a), Err(b)) if a == b => Err(a),
        (Err(Bip353Error::DnssecBogus), _) | (_, Err(Bip353Error::DnssecBogus)) => {
            Err(Bip353Error::DnssecBogus)
        }
        (Err(Bip353Error::DnssecUnsigned), _) | (_, Err(Bip353Error::DnssecUnsigned)) => {
            Err(Bip353Error::DnssecUnsigned)
        }
        _ => Err(Bip353Error::DnsUnavailable),
    }
}

fn checked_instruction(
    proof: &[u8],
    name: &Name,
    ttl: u32,
    now: i64,
) -> Result<(String, u32), Bip353Error> {
    if proof.len() > MAX_PROOF_BYTES {
        return Err(Bip353Error::DnssecBogus);
    }
    let records = parse_rr_stream(proof).map_err(|_| Bip353Error::DnssecBogus)?;
    if !records.iter().any(|record| matches!(record, RR::RRSig(_))) {
        return Err(Bip353Error::DnssecUnsigned);
    }
    let verified = verify_rr_stream(&records).map_err(|_| Bip353Error::DnssecBogus)?;
    let now = u64::try_from(now).map_err(|_| Bip353Error::DnssecBogus)?;
    if now < verified.valid_from || now >= verified.expires {
        return Err(Bip353Error::DnssecBogus);
    }
    let ttl = ttl
        .min(verified.max_cache_ttl)
        .min(u32::try_from(verified.expires - now).unwrap_or(u32::MAX));
    let txt: Vec<DnsTxtRecord> = verified
        .resolve_name(name)
        .into_iter()
        .filter_map(|record| match record {
            RR::Txt(record) => Some(&record.data),
            _ => None,
        })
        .filter_map(|txt| String::from_utf8(txt.as_vec()).ok())
        .map(|txt| DnsTxtRecord {
            strings: vec![txt],
            dnssec_validated: true,
            ttl_seconds: Some(ttl),
        })
        .collect();
    if !txt
        .iter()
        .any(|record| record.strings[0].starts_with("bitcoin:"))
    {
        return Err(Bip353Error::NoPaymentInstruction);
    }
    let (_, uri) = validated_bitcoin_record(&txt).map_err(|_| Bip353Error::DnssecBogus)?;
    Ok((uri, ttl))
}

async fn query_provider(endpoint: &str, name: &Name) -> Result<(Vec<u8>, u32), Bip353Error> {
    let window = web_sys::window().ok_or(Bip353Error::DnsUnavailable)?;
    let signal = AbortSignal::timeout_with_u32(LOOKUP_TIMEOUT_MS);
    let (mut builder, query) = ProofBuilder::new(name, TXT_TYPE);
    let mut pending = vec![query];
    let mut response_bytes = 0;
    while let Some(query) = pending.pop() {
        let body = fetch_packet(&window, endpoint, &signal, &query).await?;
        response_bytes += body.len();
        if response_bytes > MAX_PROOF_BYTES {
            return Err(Bip353Error::DnssecBogus);
        }
        let mut packet = QueryBuf::new_zeroed(0);
        packet.extend_from_slice(&body);
        pending.extend(builder.process_response(&packet)?);
    }
    builder.finish_proof().map_err(|_| Bip353Error::DnssecBogus)
}

async fn fetch_packet(
    window: &web_sys::Window,
    endpoint: &str,
    signal: &AbortSignal,
    query: &[u8],
) -> Result<Vec<u8>, Bip353Error> {
    let headers = Headers::new().map_err(|_| Bip353Error::DnsUnavailable)?;
    for header in ["accept", "content-type"] {
        headers
            .set(header, DNS_WIRE_TYPE)
            .map_err(|_| Bip353Error::DnsUnavailable)?;
    }
    let options = RequestInit::new();
    options.set_method("POST");
    options.set_mode(RequestMode::Cors);
    options.set_redirect(RequestRedirect::Error);
    options.set_credentials(RequestCredentials::Omit);
    options.set_signal(Some(signal));
    options.set_headers_headers(&headers);
    let query = Uint8Array::from(query);
    options.set_body_opt_u8_array(Some(&query));
    let request = Request::new_with_str_and_init(endpoint, &options)
        .map_err(|_| Bip353Error::DnsUnavailable)?;
    let response: Response = JsFuture::from(window.fetch_with_request(&request))
        .await
        .map_err(|_| Bip353Error::DnsUnavailable)?
        .dyn_into()
        .map_err(|_| Bip353Error::DnsUnavailable)?;
    if !response.ok() {
        return Err(Bip353Error::DnsUnavailable);
    }
    if response
        .headers()
        .get("content-type")
        .map_err(|_| Bip353Error::DnsUnavailable)?
        .as_deref()
        != Some(DNS_WIRE_TYPE)
    {
        return Err(Bip353Error::DnssecBogus);
    }
    crate::browser_fetch::read_limited(&response, MAX_PACKET_BYTES)
        .await
        .map_err(|_| Bip353Error::DnsUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use dnssec_prover::{
        rr::{Txt, TxtBytes},
        ser::write_rr,
    };

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn valid_proof_and_signature_failures_match_shared_vectors() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../satspath-conformance/vectors/bip353-dnssec.json"
        ))
        .unwrap();
        let name: Name = fixture["name"].as_str().unwrap().try_into().unwrap();
        let valid_from = fixture["valid_from"].as_i64().unwrap();
        let expires = fixture["expires"].as_i64().unwrap();
        let mut proof = hex::decode(fixture["proof_hex"].as_str().unwrap()).unwrap();
        let (bitcoin_uri, ttl) = checked_instruction(&proof, &name, 3600, valid_from).unwrap();
        assert_eq!(bitcoin_uri, fixture["uri"].as_str().unwrap());
        assert_eq!(ttl, 3600);
        let request = HandoffRequest {
            alias: "matt@mattcorallo.com".into(),
            amount_sats: 1,
            network: bitcoin::Network::Bitcoin,
            rail: satspath_core::sdk_handoff::HandoffRail::Onchain,
        };
        let resolution = Bip353Resolution {
            name: parse_bip353_name(&request.alias).unwrap(),
            bitcoin_uri,
            dnssec_validated: true,
            ttl_seconds: Some(ttl),
            resolved_at: valid_from,
            warnings: Vec::new(),
        };
        assert!(matches!(
            prepare_bip353_handoff_at(&request, &resolution, valid_from),
            Err(satspath_core::sdk_handoff::HandoffError::Rejected(
                satspath_core::SatsPathError::Bip353(reason)
            )) if reason == "record contains additional payment instructions"
        ));
        assert_eq!(
            checked_instruction(&proof, &name, 3600, expires),
            Err(Bip353Error::DnssecBogus)
        );
        *proof.last_mut().unwrap() ^= 1;
        assert_eq!(
            checked_instruction(&proof, &name, 3600, valid_from),
            Err(Bip353Error::DnssecBogus)
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn unsigned_txt_fails_closed() {
        let name: Name = "alice.user._bitcoin-payment.example.com."
            .try_into()
            .unwrap();
        let mut proof = Vec::new();
        write_rr(
            &RR::Txt(Txt {
                name: name.clone(),
                data: TxtBytes::new(b"bitcoin:address").unwrap(),
            }),
            300,
            &mut proof,
        );
        assert_eq!(
            checked_instruction(&proof, &name, 300, 1),
            Err(Bip353Error::DnssecUnsigned)
        );

        proof.pop();
        assert_eq!(
            checked_instruction(&proof, &name, 300, 1),
            Err(Bip353Error::DnssecBogus)
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn both_providers_must_agree() {
        let first = || Ok(("bitcoin:first".into(), 300));
        assert_eq!(
            consensus(first(), Ok(("bitcoin:first".into(), 200))),
            Ok(("bitcoin:first".into(), 200))
        );
        assert_eq!(
            consensus(first(), Ok(("bitcoin:second".into(), 300))),
            Err(Bip353Error::DnssecDisagreement)
        );
        assert_eq!(
            consensus(first(), Err(Bip353Error::DnssecUnsigned)),
            Err(Bip353Error::DnssecUnsigned)
        );
    }
}
