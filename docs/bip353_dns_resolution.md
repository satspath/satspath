# BIP-353 DNS Payment Instructions

SatsPath can resolve **DNSSEC-backed BIP-353 payment instructions** for domains
the receiver controls. A receiver publishes a `bitcoin:` URI in DNS; any
SatsPath-compatible client can then resolve `₿user@domain` without the sender
having the receiver locally registered.

> **Mainnet Preview only.** This is a resolver/publisher layer. SatsPath does not
> execute mainnet payments. It resolves, verifies, routes, and displays payment
> instructions — it never pays, signs, or broadcasts.

## What BIP-353 is

[BIP-353](https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki) defines
human-readable Bitcoin payment names of the form `₿user@domain`, resolved through
DNSSEC-signed DNS `TXT` records.

- Records live at: `<user>.user._bitcoin-payment.<domain>`
- The `TXT` RDATA reconstructs into a `bitcoin:` URI (BIP-321 payment instructions).
- All payment instructions **must** be DNSSEC-signed.

Example:

```
rodrigo.user._bitcoin-payment.satspath.dev TXT "bitcoin:?lno=lno1..."
```

## How SatsPath uses it

```
₿rodrigo@satspath.dev  ──parse──▶  rodrigo.user._bitcoin-payment.satspath.dev
                                          │ DNSSEC-validated TXT lookup
                                          ▼
                          bitcoin:?lno=lno1...   (BIP-321 URI)
                                          │ parse + screen
                                          ▼
                      Bip353Resolution → Mainnet-Preview QuoteResponse
```

CLI:

```bash
satspath dns resolve ₿rodrigo@satspath.dev
satspath dns resolve rodrigo@satspath.dev --json
```

Resolution rules SatsPath enforces (per BIP-353):

- Reconstruct a `TXT` record by concatenating its `<=255`-byte character-strings
  in RDATA order, **without separators**. Never concatenate across records.
- Ignore `TXT` records that do not begin with `bitcoin:`.
- If **more than one** `bitcoin:` record exists at the same name, the result is
  **invalid**.
- The payload must parse as a valid BIP-321 URI and must contain **no private
  material**.
- Do not cache longer than the DNS TTL.
- Prefer displaying verified names as `₿user@domain`.

## DNSSEC requirement (fail closed)

BIP-353 payment instructions are only trustworthy if DNSSEC-validated. SatsPath
**does not trust an upstream resolver's AD bit** — that can be spoofed by a
malicious resolver.

`DnssecPolicy` has two modes:

| Mode               | Behavior                                                                                                                       |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------ |
| `Strict` (default) | Require local cryptographic DNSSEC chain validation; **fail closed** otherwise. Never trusts upstream DoH `AD=true` flags alone. |
| `DevInsecure`      | Local testing only. Accept unvalidated records with loud warnings. Never the default; requires `--allow-insecure-dns-for-dev`. |

### Embedded Local DNSSEC Validation Engine (`HickoryDnssecTxtResolver` & `verify_dnssec_zone_chain`)

SatsPath ships an embedded local DNSSEC cryptographic validation engine in `crates/satspath-core/src/resolvers/bip353.rs`:

1. **Bundled Root Trust Anchors (`root_trust_anchors()`):**
   - Explicitly bundles and verifies the active ICANN Root KSK (key tag `38696`), while inheriting historical and standby root keys (`19036` and `20326`) from Hickory's default `TrustAnchor`.
   - Verifies that the decoded RSA public key matches RFC 4034 key tag `38696` at initialization.
   - Follows IANA trust-anchor guidance: key tags identify keys and are checked alongside full cryptographic key data; during rollovers both active and accepted successor anchors verify valid chains.
2. **Cryptographic Chain Verification (`verify_dnssec_zone_chain` & `DnssecDnsHandle`):**
   - Performs in-process RFC 4034 / RFC 4035 verification of `DNSKEY`, `RRSIG`, and `DS` records across the entire zone hierarchy (`.` → TLD → `<domain>` down to the leaf `TXT` RRset).
   - Unsigned zones (missing `DS` or `RRSIG`) fail closed with `SatsPathError::DnssecUnavailable`.
   - Tampered or expired `RRSIG` signatures and mismatched `DS` digests fail closed with `SatsPathError::NetworkError`.
   - Verifies canonical DNS wire-format RRset sorting, signature inception/expiration windows, and cryptographic signatures (RSA-SHA256 Alg 8, ECDSA P-256/P-384 Alg 13/14, Ed25519 Alg 15).
3. **Profile Resolution Separation (`Bip353Resolver::resolve_alias`):**
   - A DNS `bitcoin:` instruction without an authenticated `sp-profile` pointer returns `SatsPathError::Bip353Unauthenticated` and never fabricates a synthetic `SignedPaymentProfile`.
   - When an `sp-profile` pointer is present, it is fetched over an SSRF-protected, IP-pinned HTTPS connection with a 50 KB response bound and verified via `verify_bip353_ownership`.

## Direct TXT model (Option A)

The receiver controls their domain and publishes the record directly:

```
Name:
rodrigo.user._bitcoin-payment.satspath.dev

TXT:
bitcoin:?lno=lno1...
```

- **Pros:** simple, direct, no platform dependency.
- **Cons:** the receiver must update DNS whenever payment instructions change.

## Managed CNAME/DNAME delegation model (Option B)

The receiver delegates the BIP-353 label once to a SatsPath-managed zone, which
then maintains the `TXT`:

```
On example.com (added once by the receiver):
rodrigo.user._bitcoin-payment.example.com CNAME rodrigo.user._bitcoin-payment.satspath.dev

On satspath.dev (SatsPath-managed):
rodrigo.user._bitcoin-payment.satspath.dev TXT "bitcoin:?lno=lno1..."
```

- Both the receiver's domain chain **and** the managed zone must be DNSSEC-signed.
- The CNAME/DNAME chain must be DNSSEC-validated; resolution **fails closed** if not.
- **Pros:** the receiver configures DNS once; SatsPath can rotate instructions safely.
- **Cons:** requires trust in SatsPath managed-DNS availability; SatsPath must
  secure its DNS-provider API credentials (never committed).

## Why Gmail-style emails cannot be verified through BIP-353

BIP-353 requires publishing a DNS record under the **domain** of the name. A user
of `rodrigo@gmail.com` cannot publish `rodrigo.user._bitcoin-payment.gmail.com`
because they do not control `gmail.com`.

> SatsPath can resolve DNSSEC-backed BIP-353 payment instructions for domains where
> DNS records can be published (either by domain owners, administrators, or cooperating providers).
> For standard consumer email addresses (e.g. `alice@gmail.com`) where the provider does not publish
> BIP-353 records, SatsPath uses alternative transports (HTTPS S2S, Nostr) or the invite flow.

## Rotating payment instructions

DNS record changes require a **cryptographic identity-key signature** — never
email login alone.

```
1. The receiver holds their SatsPath identity key locally.
2. The platform builds a challenge:
   satspath-dns-update:<alias>:<dns_name>:<sha256(new_uri)>:<nonce>:<expires_at>
3. The receiver signs the challenge with their identity key.
4. The platform verifies the signature against the profile's identity_pubkey.
5. The platform updates the DNS TXT record via the DnsPublisher adapter.
6. The platform records an audit entry:
   { alias, dns_name, old_uri_hash, new_uri_hash, timestamp, identity_fingerprint }.
```

Email verification may gate **account access**, but DNS payment-instruction
changes always require identity proof.

## TTL recommendations

| Instruction kind                       | TTL          |
| -------------------------------------- | ------------ |
| Rotating on-chain address              | 300 seconds  |
| Reusable BOLT12 offer / Silent Payment | 1800 seconds |

A direct on-chain address in a record is treated as **rotating** and emits a
privacy warning at publish time.

## Prepare a direct on-chain handoff

Publish a DNSSEC-signed TXT record for the BIP-353 name with a single on-chain
instruction, such as `bitcoin:<network-appropriate-address>`. A published
`amount` is optional. When present, it must match the payer's amount exactly.

```bash
satspath dns resolve ₿alice@example.com --onchain-amount-sats 1000 --network signet --json
```

Replace the example alias with a DNSSEC-signed name carrying a Signet address.
Use `--network bitcoin` for Bitcoin mainnet. The JSON response includes the
authenticated DNS resolution and a `handoff_uri` with the exact amount. This
mode requires strict DNSSEC, rejects records containing other payment
instructions, and exits with a nonzero status on failure. DNSSEC authenticates
the published instructions. The receiving wallet or payment application can
open the handoff URI for user confirmation.

## BIP-321 payload handling

A resolved record is parsed as BIP-321 payment instructions. Supported:

- on-chain address in the URI path
- `amount` query parameter
- `lightning` (BOLT11 invoice)
- `lno` (BOLT12 offer)
- `sp` (Silent Payment address, with a dedicated exact-amount handoff)
- `ark` (Ark address, with independent ASP verification for a handoff)
- unknown non-`req-*` parameters are ignored safely
- unknown `req-*` parameters make the URI **invalid**

### Prepare a test-network Ark handoff

Publish a DNSSEC-signed `bitcoin:?ark=<address>` instruction for the recipient.
Obtain the HTTPS origin and compressed operator public key from the ASP
independently of the DNS record.

```bash
satspath dns ark-handoff ₿alice@example.com --amount-sats 2500 --network signet \
  --asp "$ARK_ASP_HTTPS_ORIGIN" --asp-key "$ARK_ASP_OPERATOR_PUBKEY"
```

The command verifies DNSSEC, the operator key in the address and the ASP's
reported network and dust limit. A published amount must match the requested
amount. The emitted BIP-321 URI carries the address and exact amount for a
wallet to confirm. This command supports test-network handoffs.

Run the **Daemon End-to-End Suite** manually in GitHub Actions with
`run_public_handoffs` enabled to test the public Arkade ASP on Mutinynet with
the router's HTTPS client. Supply `satspath_dns_aliases` to also check the
public DNSSEC delegation and resolve those names in strict mode. To exercise
the full Ark CLI handoff, supply `ark_alias` and `ark_operator_key`. The
operator key must come from an independent source.

### Optional SatsPath profile pointer extension

For richer SatsPath data without breaking BIP-321, a record may carry a
**non-required** key:

```
sp-profile=https%3A%2F%2Fsatspath.dev%2F.well-known%2Fsatspath%2Frodrigo
sp-profile-hash=<sha256>
```

Wallets that don't understand SatsPath ignore it. SatsPath can use it to fetch
the signed profile **after** BIP-353 verifies the domain.

## Security checklist

- [x] DNSSEC required; `Strict` fails closed (no AD-bit trust).
- [x] Multiple `bitcoin:` records at one name → invalid.
- [x] Non-`bitcoin:` `TXT` records ignored.
- [x] Unknown `req-*` parameters → invalid.
- [x] Private material (`seed`, `xprv`/`tprv`, `mnemonic`, `macaroon`, `cert`,
      `api_key`, `claim_key`, `refund_key`, `preimage`, …) rejected before publish
      and on resolve.
- [x] DNS updates require identity-key signatures; email-only rejected.
- [x] DNS-provider credentials never committed (trait + `MockDnsPublisher` only).
- [x] On-chain addresses use short TTL + rotation warning.
- [x] No funds moved, no signing, no broadcast — **Mainnet Preview only**.

## Example: Mainnet Preview

```bash
satspath preview ₿rodrigo@satspath.dev 1000 --mainnet
```

Expected:

```
DNSSEC: valid
BIP-353: resolved
Payment URI: bitcoin:?lno=...
Mode: Mainnet Preview
No funds moved.
```

### Profile continuity

`Bip353Resolver` persists authenticated `sp-profile` identities in
`.satspath/bip353-continuity.sqlite3`. Applications with a custom data directory
must set `with_continuity_dir`; the daemon uses its configured home. Keep this
file across restarts to retain TOFU pins, sequence counters and revocations.
Storage errors stop resolution. SQLite serializes concurrent profile updates.

A numbered profile must advance the stored sequence on each acceptance; equal
or lower counters and removal of an existing counter are rejected. As in the
local registry, legacy profiles without counters remain compatible until a
counter is adopted. Key changes require the registry's authenticated rotation or
recovery proof. An authenticated revocation persists as a terminal tombstone,
including when subsequent DNS or HTTP requests would fail.

HTTP profile fetches validate public payment metadata and reject private material
before it can be returned or persisted. Custom DNS server configurations reject
private and reserved IP addresses; `HickoryDnssecTxtResolver::with_config` returns
`Result`. Arbitrary DNS handles are available only in tests or with `test-utils`.

## Prepare a Silent Payments-only handoff

Publish a DNSSEC-signed TXT record containing `bitcoin:?sp=<address>` for the
recipient. The payer requests the amount and network explicitly.

```bash
satspath dns silent-handoff ₿rodrigo@satspath.dev --amount-sats 21001 --network regtest
```

This direct DNS path validates the signed TXT record, the BIP-352 address and
its network prefix. It checks any published amount, rejects an on-chain
fallback or any second payment instruction, and emits
`bitcoin:?sp=<address>&amount=0.00021001` for the wallet. Testnet and signet
addresses share the `tsp` prefix. For regtest, the signed DNS fixture uses
`sprt` and exercises the lookup and validation without a public alias:

```bash
cargo test -p satspath-core --test dnssec_integration silent_payment_only_handoff_from_signed_regtest_alias
```

A signed SatsPath profile can separately advertise a Silent Payment receive
address. Its profile signature authenticates the published address, and the
daemon's payable routes require independent method ownership. The wallet
performs recipient scanning, transaction construction, signing and broadcast.

## Browser WASM

With the default `bip353` feature, construct `Bip353Resolver` and call
`resolve_alias_async("₿user@example.com")`. The result is JSON containing the
validated `bitcoin_uri`, canonical DNS name, proof-bounded TTL and resolution
time. Treat the returned URI as DNS-authenticated discovery. Signed SatsPath
profile resolution and browser quote selection use a separate API.

The browser sends RFC 8484 DNS wire requests with DNSSEC requested (DO) to
Cloudflare and Google. It builds an RFC 9102 proof from each response sequence
and checks signatures, the requested name and signature validity against the
IANA root anchors embedded in `dnssec-prover`. DoH operators can withhold
responses. The browser requires both verified payment instructions to agree
before returning a URI. Both providers see the queried name.

Rejected promises expose a `code` property. `DnssecUnsigned` indicates absent
DNSSEC authentication, `DnssecBogus` covers broken or expired proof data, and
`DnssecDisagreement` indicates conflicting results from the providers.
`DnsUnavailable` covers transport failure and `NoPaymentInstruction` covers
missing records. None of these outcomes produces a payment instruction.
