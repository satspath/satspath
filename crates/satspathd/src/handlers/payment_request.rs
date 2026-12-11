//! Amount-bound requests and fee comparisons for the dashboard's external-wallet handoff.

use std::{collections::HashMap, sync::Arc};

use anyhow::{ensure, Context, Result};
use satspath_core::{bip353::parse_bip353_name, Bip353Resolver};
use satspath_router::{
    alias_handoffs::{resolve_signed_dns_handoffs, AliasHandoffRequest, ResolvedHandoffs},
    direct_fees::{select_lowest_direct_fee, validate_direct_fee, DirectFeeRequest},
    fee_book::{bind_fee_estimates, FeeBook, FeeSender},
    payment_request::{canonical_network, PaymentRequest},
    PaymentUrgency, QuoteResponse,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::{config::AppState, handlers::wallet::load_wallet, ui::qr_svg};

const DRAFT_LIFETIME: u64 = 600;
const MAX_DRAFTS: usize = 128;
const MAX_WEB_FEE_MSATS: u64 = (1 << 53) - 1;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateRequest {
    amount_sats: u64,
}

#[derive(Serialize)]
pub(crate) struct ShareRequest {
    pub(crate) link: String,
    qr_svg: String,
}

pub(crate) fn create_request(state: &AppState, body: CreateRequest) -> Result<ShareRequest> {
    let alias = load_wallet(&state.home)?
        .alias
        .context("Configure your BIP-353 alias before creating a request")?;
    let name = parse_bip353_name(&alias)?;
    let request = PaymentRequest {
        recipient: format!("{}@{}", name.user, name.domain),
        amount_sats: body.amount_sats,
        network: canonical_network(&state.network)?.to_owned(),
    };
    let link = request.link()?;
    Ok(ShareRequest {
        qr_svg: qr_svg(&link)?,
        link,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PrepareRequest {
    request: PaymentRequest,
    sender: FeeSender,
}

pub(crate) type PaymentDrafts = Arc<Mutex<HashMap<Uuid, Arc<PaymentDraft>>>>;

pub(crate) struct PaymentDraft {
    sender: FeeSender,
    bundle: ResolvedHandoffs,
    expires_at: u64,
}

#[derive(Serialize)]
pub(crate) struct PreparedRequest {
    draft_id: Uuid,
    handoffs: ResolvedHandoffs,
}

fn now() -> u64 {
    crate::types::now().max(0) as u64
}

async fn resolve(
    resolver: &Bip353Resolver,
    request: &PaymentRequest,
    sender: &FeeSender,
    previous: Option<&ResolvedHandoffs>,
) -> Result<ResolvedHandoffs> {
    let (capabilities, operator) = sender.capabilities()?;
    resolve_signed_dns_handoffs(
        resolver,
        &AliasHandoffRequest {
            recipient: &request.recipient,
            network: &request.network,
            amount_sats: request.amount_sats,
            sender: &capabilities,
            sender_ark_operator: operator,
        },
        previous,
    )
    .await
}

pub(crate) async fn prepare_request(
    state: &AppState,
    body: PrepareRequest,
) -> Result<PreparedRequest> {
    body.request.require_network(&state.network)?;
    let resolver = Bip353Resolver::new(&state.home);
    let bundle = resolve(&resolver, &body.request, &body.sender, None).await?;
    let now = now();
    let draft = Arc::new(PaymentDraft {
        sender: body.sender,
        bundle,
        expires_at: now + DRAFT_LIFETIME,
    });
    let draft_id = Uuid::new_v4();
    let mut drafts = state.payment_drafts.lock().await;
    drafts.retain(|_, draft| draft.expires_at > now);
    if let Some(oldest) = drafts
        .iter()
        .min_by_key(|(_, draft)| draft.expires_at)
        .map(|(id, _)| *id)
        .filter(|_| drafts.len() >= MAX_DRAFTS)
    {
        drafts.remove(&oldest);
    }
    let handoffs = draft.bundle.clone();
    drafts.insert(draft_id, draft);
    Ok(PreparedRequest { draft_id, handoffs })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompareRequest {
    draft_id: Uuid,
    book: FeeBook,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    rail: String,
    payment_payload: String,
    total_fee_msats: u64,
    fee_expires_at: u64,
    fee_source: String,
}

#[derive(Serialize)]
struct RouteReview {
    rail: &'static str,
    total_fee_msats: Option<u64>,
    reason: &'static str,
}

#[derive(Serialize)]
pub(crate) struct Review {
    selection: Option<Selection>,
    routes: Vec<RouteReview>,
}

async fn load_draft(state: &AppState, input: &CompareRequest) -> Result<Arc<PaymentDraft>> {
    let draft = state
        .payment_drafts
        .lock()
        .await
        .get(&input.draft_id)
        .cloned()
        .filter(|draft| draft.expires_at > now())
        .context("Payment preparation expired. Prepare again and request new quotes.")?;
    let (capabilities, operator) = draft.sender.capabilities()?;
    let (imported, imported_operator) = input.book.sender.capabilities()?;
    ensure!(
        capabilities.has_onchain == imported.has_onchain
            && capabilities.has_lightning == imported.has_lightning
            && capabilities.ark_server == imported.ark_server
            && operator == imported_operator,
        "Fee book sender does not match the payer wallet used for preparation"
    );
    Ok(draft)
}

fn compare(
    draft: &PaymentDraft,
    bundle: &ResolvedHandoffs,
    book: &FeeBook,
    now: u64,
) -> Result<Review> {
    let (capabilities, operator) = draft.sender.capabilities()?;
    let request = DirectFeeRequest {
        recipient: &draft.bundle.recipient,
        network: &draft.bundle.network,
        amount_sats: draft.bundle.amount_sats,
        urgency: PaymentUrgency::Normal,
        now,
        max_fee_msats: MAX_WEB_FEE_MSATS,
        sender: &capabilities,
        sender_ark_operator: operator,
    };
    let mut quotes = bind_fee_estimates(&request, &book.candidates, Some(bundle))?;
    for quote in &mut quotes {
        quote.expires_at = quote.expires_at.min(draft.expires_at);
    }
    let winner = select_lowest_direct_fee(&request, &quotes)?;
    let selection = winner.as_ref().and_then(|winner| {
        let QuoteResponse::Ok { qr, .. } = winner.quote.handoff else {
            return None;
        };
        Some(Selection {
            rail: winner.rail.as_str().into(),
            payment_payload: qr.clone(),
            total_fee_msats: winner.total_fee_msats,
            fee_expires_at: winner.quote.expires_at,
            fee_source: winner.quote.fee_source.to_owned(),
        })
    });
    let mut routes = Vec::new();
    for candidate in &bundle.candidates {
        let QuoteResponse::Ok {
            selected_method, ..
        } = &candidate.handoff
        else {
            continue;
        };
        let mut estimates = quotes
            .iter()
            .filter(|quote| std::ptr::eq(quote.handoff, &candidate.handoff))
            .map(|quote| validate_direct_fee(&request, quote));
        let first = estimates.next();
        let fee = first
            .into_iter()
            .chain(estimates)
            .filter_map(|entry| entry.ok().map(|(_, fee)| fee))
            .min();
        let reason = if winner
            .as_ref()
            .is_some_and(|winner| std::ptr::eq(winner.quote.handoff, &candidate.handoff))
        {
            "Selected for lowest total fee"
        } else if fee.is_some() {
            "Higher total fee or tied with the selected route"
        } else if candidate.expires_at.is_some_and(|expiry| expiry <= now) {
            "Payment instruction expired. Prepare again and request a new quote."
        } else {
            first
                .and_then(|entry| entry.err())
                .unwrap_or("Missing quote for this exact instruction")
        };
        routes.push(RouteReview {
            rail: selected_method.method_name(),
            total_fee_msats: fee,
            reason,
        });
    }
    Ok(Review { selection, routes })
}

pub(crate) async fn compare_request(state: &AppState, input: CompareRequest) -> Result<Review> {
    let draft = load_draft(state, &input).await?;
    compare(&draft, &draft.bundle, &input.book, now())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConfirmRequest {
    quote: CompareRequest,
    selection: Selection,
}

#[derive(Serialize)]
pub(crate) struct WalletInstruction {
    wallet_uri: String,
    qr_svg: String,
    expires_at: u64,
}

pub(crate) async fn confirm_request(
    state: &AppState,
    input: ConfirmRequest,
) -> Result<WalletInstruction> {
    let draft = load_draft(state, &input.quote).await?;
    ensure!(
        compare(&draft, &draft.bundle, &input.quote.book, now())?
            .selection
            .as_ref()
            == Some(&input.selection),
        "The selected quote changed or expired. Compare fresh estimates before opening the wallet."
    );
    let request = PaymentRequest {
        recipient: draft.bundle.recipient.clone(),
        network: draft.bundle.network.clone(),
        amount_sats: draft.bundle.amount_sats,
    };
    request.require_network(&state.network)?;
    let current = resolve(
        &Bip353Resolver::new(&state.home),
        &request,
        &draft.sender,
        Some(&draft.bundle),
    )
    .await
    .context("Could not revalidate the recipient. Prepare again before opening the wallet")?;
    ensure!(
        compare(&draft, &current, &input.quote.book, now())?.selection.as_ref() == Some(&input.selection),
        "The selected instruction or quote changed or expired. Prepare again and request new quotes."
    );
    let payload = input.selection.payment_payload;
    let qr_svg = qr_svg(&payload)?;
    let wallet_uri = if input.selection.rail == "lightning" {
        format!("lightning:{payload}")
    } else {
        payload
    };
    ensure!(
        input.selection.fee_expires_at > now(),
        "The quote expired. Request a new quote."
    );
    Ok(WalletInstruction {
        wallet_uri,
        qr_svg,
        expires_at: input.selection.fee_expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bech32::ToBase32;
    use bitcoin::{
        hashes::{sha256, Hash},
        secp256k1::{PublicKey, Secp256k1, SecretKey},
        Address, CompressedPublicKey, Network,
    };
    use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
    use satspath_core::{BitcoinNetwork, PaymentMethod};
    use satspath_router::{alias_handoffs::ResolvedHandoff, fee_book::FeeEstimate, QuoteRecipient};
    use std::time::Duration;

    fn regtest_routes(alias: &str, seed: u8, timestamp: u64) -> PaymentDraft {
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[seed; 32]).unwrap();
        let pubkey = PublicKey::from_secret_key(&secp, &secret);
        let address = Address::p2wpkh(&CompressedPublicKey(pubkey), Network::Regtest);
        let invoice = InvoiceBuilder::new(Currency::Regtest)
            .description("SatsPath loopback request".into())
            .payment_hash(sha256::Hash::hash(&[seed; 32]))
            .payment_secret(PaymentSecret([seed + 1; 32]))
            .min_final_cltv_expiry_delta(18)
            .amount_milli_satoshis(1_000_000)
            .duration_since_epoch(Duration::from_secs(timestamp - 5))
            .expiry_time(Duration::from_secs(300))
            .build_signed(|message| secp.sign_ecdsa_recoverable(message, &secret))
            .unwrap();
        let operator = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[7; 32]).unwrap())
            .x_only_public_key()
            .0;
        let mut ark_bytes = vec![0];
        ark_bytes.extend(operator.serialize());
        ark_bytes.extend(pubkey.x_only_public_key().0.serialize());
        let ark = bech32::encode("tark", ark_bytes.to_base32(), bech32::Variant::Bech32m).unwrap();
        let server = "https://ark.example.com";
        let route = |method, qr| ResolvedHandoff {
            handoff: QuoteResponse::Ok {
                recipient: QuoteRecipient {
                    alias: alias.into(),
                    verified: true,
                    profile_signature_verified: true,
                    identifier_verified: true,
                    identifier_verification: "regtest fixture".into(),
                    fingerprint: None,
                },
                selected_method: method,
                fee_sats: None,
                eta: None,
                reason: "regtest fixture".into(),
                qr,
                execution: None,
                wallet_hint: None,
            },
            expires_at: Some(timestamp + 270),
        };
        let candidates = vec![
            route(
                PaymentMethod::Onchain {
                    label: "Bitcoin".into(),
                    network: BitcoinNetwork::Regtest,
                    address: Some(address.to_string()),
                    pubkey_hint: None,
                    descriptor_hint: None,
                    silent_payment_pubkey: None,
                    address_list: vec![],
                },
                format!("bitcoin:{address}?amount=0.00001000"),
            ),
            route(
                PaymentMethod::Lightning {
                    label: "Lightning".into(),
                    lightning_address: Some(alias.into()),
                    lnurl: None,
                    bolt12: None,
                    receiver_pubkey: Some(pubkey.to_string()),
                },
                invoice.to_string(),
            ),
            route(
                PaymentMethod::Ark {
                    label: "Ark".into(),
                    server: server.into(),
                    pubkey: pubkey.to_string(),
                    vtxo_pointer: None,
                    opaque_uri: Some(ark.clone()),
                    proof: None,
                    expires_at: None,
                },
                format!("bitcoin:?ark={ark}&amount=0.00001000"),
            ),
        ];
        PaymentDraft {
            sender: FeeSender {
                onchain: true,
                lightning: true,
                ark_server: Some(server.into()),
                ark_operator: Some(operator.to_string()),
            },
            bundle: ResolvedHandoffs {
                recipient: alias.into(),
                network: "regtest".into(),
                amount_sats: 1000,
                candidates,
                rejected: vec![],
            },
            expires_at: timestamp + DRAFT_LIFETIME,
        }
    }

    #[test]
    fn regtest_request_reports_cheapest_fresh_route_in_both_directions() {
        let timestamp = now();
        for (alias, seed, fees, winner) in [
            ("chelo@satspath.com", 4, [2200, 300, 800], "lightning"),
            ("truja@satspath.com", 5, [2200, 800, 300], "ark"),
        ] {
            let mut draft = regtest_routes(alias, seed, timestamp);
            let link = PaymentRequest {
                recipient: alias.into(),
                network: "regtest".into(),
                amount_sats: 1000,
            }
            .link()
            .unwrap();
            let request = PaymentRequest::from_link(&link).unwrap();
            assert_eq!(request.recipient, alias);
            assert_eq!(request.amount_sats, 1000);
            assert!(request.require_network("signet").is_err());
            request.require_network("regtest").unwrap();

            let mut book = FeeBook {
                sender: draft.sender.clone(),
                candidates: draft
                    .bundle
                    .candidates
                    .iter()
                    .zip(fees)
                    .map(|(candidate, fee)| FeeEstimate {
                        handoff: candidate.handoff.clone(),
                        network: draft.bundle.network.clone(),
                        amount_sats: 1000,
                        urgency: PaymentUrgency::Normal,
                        available: true,
                        total_fee_msats: Some(fee),
                        fee_source: "payer regtest wallet fixture".into(),
                        quoted_at: timestamp - 1,
                        expires_at: timestamp + 60,
                    })
                    .collect(),
            };
            let review = compare(&draft, &draft.bundle, &book, timestamp).unwrap();
            let selection = review.selection.unwrap();
            assert_eq!(selection.rail, winner);
            assert_eq!(selection.total_fee_msats, 300);
            assert_eq!(review.routes.len(), 3);
            assert_eq!(
                review
                    .routes
                    .iter()
                    .filter(|route| route.reason.starts_with("Higher"))
                    .count(),
                2
            );
            let winning_index = if winner == "lightning" { 1 } else { 2 };
            book.candidates[winning_index].expires_at = timestamp;
            assert_ne!(
                compare(&draft, &draft.bundle, &book, timestamp)
                    .unwrap()
                    .selection
                    .unwrap(),
                selection
            );
            book.candidates[winning_index].expires_at = timestamp + 60;
            book.candidates[winning_index].available = false;
            assert_ne!(
                compare(&draft, &draft.bundle, &book, timestamp)
                    .unwrap()
                    .selection
                    .unwrap(),
                selection
            );
            book.candidates[winning_index].available = true;
            book.candidates[winning_index].amount_sats = 1001;
            assert_ne!(
                compare(&draft, &draft.bundle, &book, timestamp)
                    .unwrap()
                    .selection
                    .unwrap(),
                selection
            );
            book.candidates[winning_index].amount_sats = 1000;
            book.candidates[0].total_fee_msats = None;
            assert_eq!(
                compare(&draft, &draft.bundle, &book, timestamp)
                    .unwrap()
                    .routes[0]
                    .reason,
                "Missing total fee quote"
            );
            assert!(compare(&draft, &draft.bundle, &book, timestamp + 60)
                .unwrap()
                .selection
                .is_none());

            // Even when a fee estimate is still valid independently, expiry of its
            // invoice prevents selection.
            book.candidates[1].expires_at = timestamp + 400;
            draft.bundle.candidates[1].expires_at = Some(timestamp + 295);
            assert!(compare(&draft, &draft.bundle, &book, timestamp + 295)
                .unwrap()
                .selection
                .is_none());

            draft.sender.ark_operator = Some(
                PublicKey::from_secret_key(
                    &Secp256k1::new(),
                    &SecretKey::from_slice(&[8; 32]).unwrap(),
                )
                .x_only_public_key()
                .0
                .to_string(),
            );
            let review = compare(&draft, &draft.bundle, &book, timestamp).unwrap();
            assert_eq!(
                review.routes[2].reason,
                "Payer and recipient use different Ark operators"
            );
            book.candidates.clear();
            let review = compare(&draft, &draft.bundle, &book, timestamp).unwrap();
            assert!(review.selection.is_none());
            assert_eq!(
                review.routes[0].reason,
                "Missing quote for this exact instruction"
            );
            draft.bundle.candidates.clear();
            assert!(compare(&draft, &draft.bundle, &book, timestamp)
                .unwrap()
                .selection
                .is_none());
        }
    }
}
