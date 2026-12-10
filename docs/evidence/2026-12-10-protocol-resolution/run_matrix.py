#!/usr/bin/env python3
"""Run the named resolution regressions and record exact Cargo test results."""

import argparse
from collections import Counter
from datetime import UTC, datetime
import json
from pathlib import Path
import re
import subprocess
import sys
import time


# (Cargo package, test target, test suffix, expected behavior)
CASES = {
    "BIP-353 / DNSSEC": [
        ("satspath-core", "dnssec_integration", "test_embedded_dnssec_zone_chain_valid_tampered_and_unsigned", "A valid signed chain resolves. A tampered or unsigned chain is rejected."),
        ("satspath-core", "dnssec_integration", "signature_validity_window_boundaries", "Signature inception and expiry are enforced at the boundary."),
        ("satspath-core", "dnssec_integration", "missing_authentication_at_every_zone_fails_closed", "Missing authentication at any delegation blocks resolution."),
        ("satspath-core", "dnssec_integration", "untrusted_root_is_rejected", "A DNS root outside the configured trust anchors is rejected."),
        ("satspath-core", "dnssec_integration", "authenticated_but_mismatched_ds_digest_is_rejected", "An authenticated DS with the wrong digest cannot authorize a child DNSKEY."),
        ("satspath-core", "dnssec_integration", "sha384_delegations_preserve_txt_chunks_records_and_ttls", "SHA-384 delegations validate and preserve TXT payloads and TTLs."),
    ],
    "Bitcoin on-chain": [
        ("satspath-core", "dnssec_integration", "typed_onchain_handoff_from_signed_signet_alias", "A signed Signet alias produces the exact URI. Wrong amount, wrong network and expiry are rejected."),
        ("satspath-core", "satspath_core", "direct_onchain_handoff_requires_authenticated_exact_payment_terms", "An exact one-sat handoff resolves. Unauthenticated or mixed instructions cannot produce a direct handoff."),
        ("satspath-core", "bip353_handoff_boundaries", "expired_dns_onchain_resolution_must_not_make_a_handoff", "An expired DNS answer cannot produce an on-chain handoff."),
        ("satspath-core", "bip353_handoff_boundaries", "direct_regtest_onchain_must_match_the_wallet_handoff_network_policy", "The DNS resolver and wallet validator agree on the Regtest network policy."),
        ("satspath-router", "satspath_router", "rejects_ambiguous_or_malformed_bitcoin_uris", "Ambiguous amounts and malformed Bitcoin URIs are rejected."),
        ("satspath-router", "satspath_router", "segwit_hrps_bind_testnet_and_regtest_but_legacy_does_not", "SegWit address prefixes separate networks. Ambiguous legacy test addresses are rejected."),
    ],
    "Lightning / BOLT11": [
        ("satspath-router", "satspath_router", "lightning_handoff_pins_proof_invoice_and_expiry", "A pinned signed profile and matching ownership proof produce a bound invoice. Wrong pins and stale or mismatched proofs are rejected."),
        ("satspath-router", "satspath_router", "bolt11_requires_valid_signature_payee_network_amount_and_expiry", "The common wallet handoff checks the invoice signature, receiver key, network, exact amount and expiry."),
        ("satspath-router", "satspath_router", "invoice_amount_mismatch_fails", "A signed invoice for a different amount is rejected."),
        ("satspath-router", "satspath_router", "zero_or_missing_amount_fails", "A zero-amount or amountless invoice cannot satisfy an exact payment request."),
        ("satspath-router", "satspath_router", "expired_invoice_fails", "An expired invoice cannot be used."),
        ("satspath-router", "satspath_router", "lnurl_receive_pointers_reject_ambiguous_urls", "Ambiguous or unsafe LNURL receipt URLs are rejected."),
    ],
    "BOLT12": [
        ("satspath-router", "satspath_router", "dns_handoff_accepts_cln_invoice_only_for_the_exact_offer_amount_chain_and_ttl", "An archived Core Lightning regtest invoice binds to its offer. Wrong amount, chain, offer and expired DNS are rejected."),
        ("satspath-core", "satspath_core", "validates_standard_invoice_and_binds_it_to_the_exact_offer", "The standard invoice signature and the commitment to the requested offer are validated."),
        ("satspath-core", "satspath_core", "validates_core_lightning_regtest_invoice_from_the_proxy", "An invoice captured from the Core Lightning proxy flow validates on regtest."),
        ("satspath-router", "bolt12_integration", "test_cln_ldk_bolt12_offer_parsing_and_blinded_paths", "CLN and LDK fixtures resolve to parsed offers with usable blinded paths."),
        ("satspath-router", "bolt12_integration", "test_bolt12_routing_rejects_undecoded_offer", "An undecodable offer cannot produce a route."),
        ("satspath-router", "bolt12_integration", "profile_bolt12_expiry_is_enforced_before_route_selection", "An expired offer from a signed profile cannot be selected."),
    ],
    "Silent Payments / BIP-352": [
        ("satspath-core", "dnssec_integration", "silent_payment_only_handoff_from_signed_regtest_alias", "The signed Silent Payment alias yields the exact receipt address. Mixed rails, wrong network and unverified DNS fail."),
        ("satspath-core", "bip353_handoff_boundaries", "expired_dns_silent_payment_resolution_must_not_make_a_handoff", "An expired DNS answer cannot supply a Silent Payment handoff."),
        ("satspath-router", "satspath_router", "silent_payment_handoff_validates_bip321_uri", "The BIP-321 sp parameter must match the expected Silent Payment address and amount."),
        ("satspath-router", "silent_payments_integration", "silent_payment_profile_and_wallet_handoff_preserve_network_and_amount", "Signed profile discovery and the wallet handoff preserve the address, network and exact amount."),
        ("satspath-router", "silent_payments_integration", "network_context_is_enforced_before_generating_outputs", "Wallet output preparation rejects a network mismatch before deriving outputs."),
        ("satspath-router", "silent_payments_integration", "scanner_skips_invalid_curve_points_and_detects_valid_outputs", "The scanner skips unusable curve points and detects the matching output."),
    ],
    "Arkade": [
        ("satspath-router", "satspath_router", "official_sdk_vector_decodes_without_reencoding", "The official Arkade SDK address vector decodes without normalization or re-encoding."),
        ("satspath-router", "satspath_router", "qr_binds_address_amount_network_and_all_parameters", "The generated URI binds address, network and amount. Tampered parameters are rejected."),
        ("satspath-router", "satspath_router", "malformed_and_legacy_addresses_fail_closed", "Malformed and legacy Ark pointers fail closed."),
        ("satspath-router", "satspath_router", "discovery_parameters_bind_operator_and_network", "Operator key and ASP network must match the discovered server and wallet address."),
        ("satspath-router", "satspath_router", "shared_handoff_checker_enforces_the_same_address_policy", "The shared handoff checker applies the same Ark address policy as the receive path."),
        ("satspath-router", "satspath_router", "dnssec_ark_handoff_requires_exact_network_amount_and_independent_asp_pin", "A valid Ark handoff preserves the exact network and amount. Wrong pin, DNS expiry, unsigned or mixed DNS and invalid amounts are rejected."),
    ],
}


def read_targets(lines):
    executables = {}
    for line in lines:
        message = json.loads(line)
        if message.get("reason") != "compiler-artifact" or not message.get("executable"):
            continue
        package = next(
            (name for name in ("satspath-core", "satspath-router")
             if Path(message["manifest_path"]).parent.name == name),
            None,
        )
        if package and message["profile"]["test"]:
            executables[package, message["target"]["name"]] = message["executable"]
    return executables


def build_targets(root, offline):
    command = [
        "cargo", "test", "-p", "satspath-core", "-p", "satspath-router",
        "--lib", "--tests", "--no-run", "--message-format=json",
    ]
    if offline:
        command.append("--offline")
    completed = subprocess.run(command, cwd=root, text=True, stdout=subprocess.PIPE, check=True)
    return read_targets(completed.stdout.splitlines())


def run_cases(root, targets):
    results = []
    listings = {}
    for family, cases in CASES.items():
        for number, (package, target, suffix, expected) in enumerate(cases, 1):
            executable = targets[package, target]
            if executable not in listings:
                output = subprocess.check_output([executable, "--list"], cwd=root, text=True)
                listings[executable] = [line[:-6] for line in output.splitlines() if line.endswith(": test")]
            matches = [name for name in listings[executable] if name.split("::")[-1] == suffix]
            if len(matches) != 1:
                raise ValueError(f"{package}/{target}: expected one test matching {suffix!r}, got {matches}")
            name = matches[0]
            started = time.monotonic()
            run = subprocess.run(
                [executable, "--exact", name, "--test-threads", "1"],
                cwd=root, text=True, capture_output=True, timeout=90,
            )
            passed = run.returncode == 0 and re.search(r"test result: ok\. 1 passed; 0 failed; 0 ignored", run.stdout)
            results.append({
                "family": family, "case": number, "package": package, "target": target, "test": name,
                "expected": expected, "status": "passed" if passed else "failed",
                "duration_ms": round((time.monotonic() - started) * 1000),
                "result": next((line for line in run.stdout.splitlines() if line.startswith("test result:")), ""),
            })
            print(f"{family} {number}: {results[-1]['status']} ({name})", file=sys.stderr)
            if not passed:
                print(run.stdout + run.stderr, file=sys.stderr)
    return results


def main():
    root = Path(__file__).resolve().parents[3]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="Use cached Cargo dependencies.")
    args = parser.parse_args()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    targets = build_targets(root, args.offline)
    results = run_cases(root, targets)
    print(json.dumps({
        "source_commit": revision,
        "recorded_at_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "scope": "local named Rust regression and integration tests",
        "summary": dict(Counter(row["status"] for row in results)),
        "cases": results,
    }, indent=2))
    return int(any(row["status"] != "passed" for row in results))


if __name__ == "__main__":
    sys.exit(main())
