# Public rail acceptance

Configure these repository variables before running the Public Rail Acceptance
workflow manually. Publishing packages requires the same workflow to pass.

| Variable | Expected fixture |
| --- | --- |
| `SATSPATH_LIVE_ONCHAIN_ALIAS` | Public DNSSEC-authenticated BIP-353 name with a signet address that accepts 21,000 sats |
| `SATSPATH_LIVE_LIGHTNING_ALIAS` | Public HTTPS SatsPath profile with a verified Lightning method |
| `SATSPATH_LIVE_LIGHTNING_ADDRESS` | The profile's Lightning Address with a test-network LNURL endpoint that accepts 2,500 sats |
| `SATSPATH_LIVE_LIGHTNING_RECEIVER_KEY` | Independently known public key of the testnet Lightning receiver |
| `SATSPATH_LIVE_LIGHTNING_NETWORK` | Optional BOLT11 network. Defaults to `signet`; accepts `signet` or `testnet`. |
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
