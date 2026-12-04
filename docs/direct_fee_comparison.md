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
