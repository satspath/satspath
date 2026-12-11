"""Expose the signed fixture and invoice callback for an isolated Testnet node."""

import json
import secrets
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit


AMOUNT = 2_500_000
METADATA = json.dumps([["text/plain", "SatsPath Testnet test invoice"]], separators=(",", ":"))
PROOF = "/.well-known/satspath/lightning/testnet-ln"
LNURL = "/.well-known/lnurlp/testnet-ln"
CALLBACK = "/lnurl"


def run(origin, port, receiver, directory):
    lightning = ["docker", "exec", receiver, "lightning-cli", "--network=testnet"]
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}", urlsplit(origin).netloc}

    class RequestHandler(BaseHTTPRequestHandler):
        def parse_request(self):
            if not super().parse_request():
                return False
            hosts = self.headers.get_all("Host") or []
            if len(hosts) != 1 or hosts[0].lower() not in allowed_hosts:
                self.send_error(400, "unexpected Host for Testnet fixture")
                return False
            return True

        def reject_method(self):
            self.send_error(405, "Testnet fixture only accepts GET")

        do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = reject_method

        def respond(self, status, body, content_type="application/json"):
            if not isinstance(body, bytes):
                body = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == PROOF and (directory / "proof.txt").is_file():
                self.respond(200, (directory / "proof.txt").read_bytes(), "text/plain")
            elif self.path.startswith("/.well-known/satspath/authorization/"):
                authorization = directory / "authorization.txt"
                if (directory / "authorization-path").is_file() and self.path == (directory / "authorization-path").read_text():
                    self.respond(200, authorization.read_bytes(), "text/plain")
                else:
                    self.send_error(404)
            elif self.path == LNURL:
                self.respond(200, {
                    "tag": "payRequest",
                    "callback": origin + CALLBACK,
                    "minSendable": AMOUNT,
                    "maxSendable": AMOUNT,
                    "metadata": METADATA,
                })
            elif self.path == f"{CALLBACK}?amount={AMOUNT}":
                self.invoice()
            else:
                self.respond(404, {"status": "ERROR", "reason": "unknown Testnet fixture request"})

        def invoice(self):
            try:
                result = subprocess.check_output([
                    *lightning, "-k", "invoice", f"amount_msat={AMOUNT}msat",
                    f"label=public-testnet-{secrets.token_hex(12)}",
                    f"description={json.dumps(METADATA)}", "deschashonly=true", "expiry=300",
                ], timeout=10)
                invoice = json.loads(result)["bolt11"]
                if not invoice.startswith("lntb"):
                    raise ValueError("unexpected Lightning network")
            except (subprocess.SubprocessError, ValueError, KeyError):
                self.respond(503, {"status": "ERROR", "reason": "Testnet invoice unavailable"})
                return
            self.respond(200, {"pr": invoice, "routes": []})

    HTTPServer(("127.0.0.1", port), RequestHandler).serve_forever()


if __name__ == "__main__":
    host, listen_port, container, fixture_dir = sys.argv[1:]
    run(host, int(listen_port), container, Path(fixture_dir))
