# Public rail acceptance

Configure these repository variables for the scheduled checks and package
publication. The manual Public Rail Acceptance run also accepts public fixture
values as workflow inputs.

| Variable | Expected fixture |
| --- | --- |
| `SATSPATH_LIVE_ONCHAIN_ALIAS` | Public DNSSEC-authenticated BIP-353 name with a signet address that accepts 21,000 sats |
| `SATSPATH_LIVE_LIGHTNING_ALIAS` | Public HTTPS SatsPath profile with a verified Lightning method |
| `SATSPATH_LIVE_LIGHTNING_ADDRESS` | The profile's Lightning Address with a test-network LNURL endpoint that accepts 2,500 sats |
| `SATSPATH_LIVE_LIGHTNING_RECEIVER_KEY` | Independently known public key of the testnet Lightning receiver |
| `SATSPATH_LIVE_LIGHTNING_NETWORK` | Optional BOLT11 network. Defaults to `signet` and also accepts `testnet`. |
| `SATSPATH_LIVE_ARK_ALIAS` | Public DNSSEC-authenticated Ark name for Mutinynet that accepts 21,000 sats |
| `SATSPATH_LIVE_ARK_OPERATOR_KEY` | Independent compressed public key of the Mutinynet ASP operator |

Set `SATSPATH_PUBLIC_SMOKE_ENABLED=true` after the fixtures are published to run
the same checks nightly. The workflow reports missing variables before building
the clients. Each rail has a separate check. The Lightning test identifies
failures during HTTPS discovery, ownership verification, and invoice handling.
After a rail check fails, the workflow also prints public DS and TXT counts
for the configured DNS names. The native DNSSEC validation determines whether
the handoff can proceed.
The tests prepare handoffs and request a testnet invoice. They require no funds
or private keys.

The Daemon End-to-End Suite accepts `ephemeral_lightning=true` for a public
HTTPS Signet smoke test without a registered domain. The job creates an
isolated Core Lightning node and serves a freshly signed profile, an ownership
proof and an LNURL callback through a temporary Cloudflare Quick Tunnel. It
checks an exact 2,500-sat invoice and closes the tunnel at the end of the job.
Package publication requires the separately configured persistent fixtures.

When choosing a new DNS provider, use the manual Daemon End-to-End Suite input
`probe_dnssec_domains` to check that each authoritative zone has a public,
authenticated DS record. The strict rail checks also validate the complete
chain and the BIP-353 TXT record for each configured alias.
