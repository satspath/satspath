# Protocol resolution validation

This report covers the SatsPath source at `778ccea5c80a063826e58f7b69c73e1a0e8caac8`.
It records six named local Rust tests per family, fresh Core Lightning invoice
checks in regtest, and a separate public DNSSEC and rail acceptance run.

- [English report](protocol-resolution-validation.pdf)
- [Machine-readable results](validation.json)
- [Local matrix runner](run_matrix.py)
- [Public GitHub Actions run](https://github.com/satspath/satspath/actions/runs/48640696192)

| Family | Local cases | Additional evidence |
| --- | ---: | --- |
| BIP-353 and DNSSEC | 6 | Public authenticated DS |
| Bitcoin on-chain | 6 | Exact 21,000-sat Signet instruction from a public alias |
| Lightning BOLT11 | 6 | Fresh invoices on regtest and the public 2,500-sat Signet invoice |
| BOLT12 | 6 | Fresh CLN regtest invoices accepted for the exact offer and amount |
| Silent Payments | 6 | Signed local DNS and receiver-scanning integration |
| Arkade | 6 | Exact 21,000-sat Mutinynet instruction from a public alias with operator pin checked |

The fresh regtest checks validate invoices for the exact receiver and amount,
then repeat with an amount one sat higher and with the opposite profile. They
cover both Chelo-to-Truja and Truja-to-Chelo at new amounts. These are
instruction-resolution checks. Receiver-confirmed transfers from the earlier
exercise are recorded in the [bilateral pilot](../2026-12-10-bilateral-wallet-pilot/bilateral-wallet-pilot.pdf).

To reproduce the 36 local cases from the repository root, use Python 3.11 or
later and the Rust toolchain required by the repo.

```sh
python3 docs/evidence/2026-12-10-protocol-resolution/run_matrix.py > validation.local.json
```

The runner builds the existing test targets and executes each listed test by
its full name. An unexpected failure or skipped case returns a nonzero status.
The live rows have their own workflow links and are outside this command.

The first public Lightning attempt stopped at Cloudflare Quick Tunnel provisioning
with HTTP 429. The retry validated the signed profile, ownership proof and invoice.
