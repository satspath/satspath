# Public rail acceptance

Scheduled checks and package publication use the public Signet and Mutinynet
fixtures by default. These repository variables replace the defaults. Manual
Public Rail Acceptance inputs take precedence over repository variables.

| Variable | Expected fixture | Required |
| --- | --- | --- |
| `SATSPATH_LIVE_ONCHAIN_ALIAS` | Public DNSSEC-authenticated BIP-353 name with a Signet address that accepts 21,000 sats | Uses the bundled fixture when unset |
| `SATSPATH_LIVE_ARK_ALIAS` | Public DNSSEC-authenticated Ark name for Mutinynet that accepts 21,000 sats | Uses the bundled fixture when unset |
| `SATSPATH_LIVE_ARK_OPERATOR_KEY` | Independent compressed public key of the Mutinynet ASP operator | Uses the bundled fixture when unset |
| `SATSPATH_LIVE_LIGHTNING_ALIAS` | Public HTTPS SatsPath profile with a verified Lightning Address method. The matching method leaves `lnurl` and `bolt12` unset. | With persistent Lightning |
| `SATSPATH_LIVE_LIGHTNING_ADDRESS` | The profile's Lightning Address with a test-network LNURL endpoint that accepts 2,500 sats | With persistent Lightning |
| `SATSPATH_LIVE_LIGHTNING_RECEIVER_KEY` | Independently known public key of the testnet Lightning receiver | With persistent Lightning |
| `SATSPATH_LIVE_LIGHTNING_NETWORK` | BOLT11 network. Defaults to `signet` and also accepts `testnet`. | Optional |

The public default aliases are `signet-onchain@satspath.com` and
`mutinynet-ark@satspath.com`. The Ark operator key is pinned in the workflow
and recorded in the [public pilot evidence](evidence/2026-12-10-bilateral-wallet-pilot/evidence.json).
Set `SATSPATH_PUBLIC_SMOKE_ENABLED=false` to pause scheduled checks. Each rail has a separate check. The Lightning test identifies
failures during HTTPS discovery, ownership verification, and invoice handling.
After a rail check fails, the workflow also prints public DS and TXT counts
for the configured DNS names. The native DNSSEC validation determines whether
the handoff can proceed.
The tests prepare handoffs and request a testnet invoice. They require no funds
or private keys.

When all three persistent Lightning values are empty, public acceptance uses
an isolated Core Lightning node on Signet. The job serves a freshly signed
profile, an ownership proof and an LNURL callback through a Cloudflare Quick
Tunnel. It checks an exact 2,500-sat invoice and closes the tunnel at the end
of the job. It retries temporary provisioning failures with backoff. A
partially configured persistent fixture fails the checks. The fixture server
binds to loopback and accepts GET requests with the loopback authority or the
exact public HTTPS tunnel host.

The public Lightning producer verifies the signed profile and HTTPS method
ownership, fetches a fresh 2,500-sat invoice and passes a temporary quote to
`satspath check-handoff` in a separate process. The CLI independently checks
the expected alias, amount, invoice network and pinned receiver key and rejects
an incompatible amount. The named CI regression also checks expired ownership,
expired invoices and incompatible payer bounds. A manual run needs a built CLI
at the absolute path `SATSPATH_NATIVE_CLI` (the disposable script defaults to
`target/debug/satspath`). The daemon-specific public evidence is tracked in
[#205](https://github.com/satspath/satspath/issues/205).

To test a branch before merging, dispatch the Daemon End-to-End Suite with
`public_onchain_alias`, `ark_alias` and `ark_operator_key`. To test just the
disposable Lightning fixture, provide `ephemeral_lightning=true`.

When choosing a new DNS provider, use the manual Daemon End-to-End Suite input
`probe_dnssec_domains` to check that each authoritative zone has a public,
authenticated DS record. The strict rail checks also validate the complete
chain and the BIP-353 TXT record for each configured alias.

### Release packaging rehearsal

Dispatch **Daemon End-to-End Suite** on the branch under test with
`rehearse_public_release=true` and the known Signet on-chain and Mutinynet
fixtures. This invokes the release workflow's public acceptance and package
jobs. Both Cargo and WASM artifacts should appear after all rails pass.
Repeat with an invalid on-chain alias while keeping the Ark inputs fixed.
Confirm the on-chain check fails, both package jobs are skipped, and no
release artifacts appear. The publish jobs require a published release event.

The nightly is scheduled at 04:20 UTC and uses the same fixture defaults.
Verify the scheduled run with
`gh run list --workflow public-rail-acceptance.yml --event schedule`
and inspect its rail results before counting it as nightly evidence.
The [manual acceptance run](https://github.com/satspath/satspath/actions/runs/48712624237)
covers DNSSEC, Signet on-chain and Lightning, and Mutinynet Ark.
