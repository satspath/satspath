# Compare direct fees before a wallet approves payment

```bash
satspath compare-direct-fees sender-estimates.json \
  --recipient alice@example.com --network signet --amount-sats 21000 \
  --urgency normal --max-fee-msats 100000
```

The sender's payment client supplies a JSON object with `sender` and
`candidates`. The `sender` object contains the spendable capabilities
`onchain` and `lightning`, and optionally `ark_server` with the x-only
`ark_operator` key for its own Ark account.

Every candidate includes a `handoff` from the client's trusted resolution
and ownership path, using the existing `QuoteResponse` shape. It also includes
the `network`, `amount_sats`, `urgency` (`Urgent`, `Commercial`, `Normal`
or `Economy`), `available`, `total_fee_msats`, `fee_source`, `quoted_at`
and `expires_at`. Times are Unix seconds. An unknown fee uses `null`.
An estimate covers the exact handoff, including Lightning route availability.

The command compares eligible fees, returns the selected rail and payment
payload for wallet review, or returns `no_route`. Before approving, the wallet
checks the chosen payment and fee against its current state.

## Resolve an alias and compare direct fees

Provide the payer's supported rails in `sender.json`. The Ark server and
x-only operator key belong together when the payer supports direct Ark.

```json
{"onchain":true,"lightning":true}
```

Resolve a public BIP-353 alias or supply an independently verified compressed
identity key for a signed profile. The resolver prepares exact public payment
payloads for the payer to estimate and includes any known proof expiry.

```sh
satspath resolve-direct-handoffs sender.json --recipient alice@example.com \
  --amount-sats 2500 --network signet --identity-pin "$identity_key" > resolved.json
```

Use `--dns` instead of `--identity-pin` for strict BIP-353 discovery. Signed
profiles can return independently verified on-chain, BOLT11 and same-operator
Ark candidates. The DNS path prepares direct on-chain or Ark instructions.
The rejection list describes advertised candidates that failed preparation.

Copy the exact handoffs into the payer's fee book and attach its estimates.
Supply the resolver output to compare the estimates against those exact
payloads and their expiry. Keep that file as trusted local resolver output.

```sh
satspath compare-direct-fees fees.json --resolved-handoffs resolved.json \
  --recipient alice@example.com --amount-sats 2500 --network signet \
  --urgency normal --max-fee-msats 10000
```
