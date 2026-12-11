import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const packageDir = resolve(process.argv[2] ?? "pkg/satspath-wasm");
const chromium = process.env.CHROMIUM ?? "google-chrome";
const signedProfileBuild = process.argv.includes("--signed-profile-handoff");
const nativeCli = process.env.SATSPATH_NATIVE_CLI;
const browserHome = await mkdtemp(join(tmpdir(), "satspath-browser-"));

let nativeVectors = [];
const privateCanary = "nsec1-satspath-diagnostics-fixture";

const html = `<!doctype html><meta charset="utf-8"><script type="module">
  const fetchLocal = window.fetch.bind(window);
  const check = (condition, description) => { if (!condition) throw new Error(description); };
  const diagnosticMessages = [];
  for (const level of ["log", "debug", "info", "warn", "error"]) {
    const original = console[level].bind(console);
    console[level] = (...args) => {
      diagnosticMessages.push(args.map(value => typeof value === "object"
        ? JSON.stringify(value) ?? String(value) : String(value)).join(" "));
      original(...args);
    };
  }
  window.addEventListener("error", event => diagnosticMessages.push(event.message));
  window.addEventListener("unhandledrejection", event => diagnosticMessages.push(String(event.reason)));
  try {
    const {
      default: init, Bip353Resolver, ChainResolver, derive_identity_keypair_from_seed, quote, sign_profile_json,
    } = await import("/satspath_wasm.js");
    await init();
    const alias = "alice@example.com";
    await new Bip353Resolver().prepare_handoff_async({
      alias, amount_sats: 0, network: "bitcoin", rail: "onchain",
    }).then(
      () => { throw new Error("typed DNS handoff accepted a zero amount"); },
      error => check(error?.code === "InvalidRequest", "typed DNS handoff must reject a zero amount"),
    );
    const keys = derive_identity_keypair_from_seed(new Uint8Array(32).fill(42), 7);
    const address = "bc1qztwy6xen3zdtt7z0vrgapmjtfz8acjkfp5fp7l";
    const profile = {
      alias,
      identity_pubkey: keys.pubkey_hex,
      updated_at: 1700000000,
      sequence: 1,
      methods: [{type: "Onchain", label: "Bitcoin", network: "Mainnet", address}],
    };
    const signed = {profile, signature: sign_profile_json(JSON.stringify(profile), keys.secret_key_hex)};
    keys.free();

    const dnsRequests = [];
    let externalLookups = 0;
    let remote = signed;
    let previousSuffix = false;
    let lightningFixture;
    window.fetch = async (input, options) => {
      const url = new URL(input instanceof Request ? input.url : input, location.href);
      if (url.origin === location.origin) return fetchLocal(input, options);
      if (["https://cloudflare-dns.com", "https://dns.google"].includes(url.origin)) {
        check(input instanceof Request && input.method === "POST" && url.pathname === "/dns-query" &&
          url.search === "" && input.headers.get("content-type") === "application/dns-message",
          "DoH must send a DNS message over HTTPS without query-string metadata");
        check(input.redirect === "error" && input.credentials === "omit", "DoH fetch policy changed");
        dnsRequests.push(Array.from(new Uint8Array(await input.arrayBuffer()).slice(2)));
        return new Response(new Uint8Array(65_536), {
          headers: { "Content-Type": "application/dns-message" },
        });
      }
      if (lightningFixture && url.origin === "https://example.com") {
        if (url.pathname === "/.well-known/satspath/lightning/verified-lightning") {
          return new Response(lightningFixture.proof_body);
        }
        if (url.pathname === "/.well-known/lnurlp/verified-lightning") {
          return Response.json({
            tag: "payRequest", minSendable: 2500000, maxSendable: 2500000,
            callback: "https://example.com/fetch-fixture-invoice",
          });
        }
        if (url.pathname === "/fetch-fixture-invoice") {
          check(url.search === "?amount=2500000", "incorrect amount sent to LNURL");
          return Response.json({pr: lightningFixture.invoice});
        }
      }
      if (url.href === "https://example.com/.well-known/satspath/alice") {
        externalLookups++;
        return previousSuffix ? new Response(null, {status: 404}) : Response.json(remote);
      }
      if (url.href === "https://example.com/.well-known/satspath/alice.json" && previousSuffix) {
        externalLookups++;
        return Response.json(remote);
      }
      if (url.hostname === "mempool.space") {
        return Response.json({fastestFee: 5, halfHourFee: 4, hourFee: 3, economyFee: 2, minimumFee: 1});
      }
      throw new Error("unexpected network request " + url.href);
    };

    for (const amount_sats of [1, 21_000]) {
      await new Bip353Resolver().prepare_handoff_async({
        alias, amount_sats, network: "bitcoin", rail: "onchain",
      }).then(
        () => { throw new Error("SDK accepted a response above the DNS packet limit"); },
        error => check(error?.code === "DnsUnavailable", "expected oversized DoH response rejection"),
      );
    }
    check(dnsRequests.length === 4 && dnsRequests.every(packet =>
      JSON.stringify(packet) === JSON.stringify(dnsRequests[0])),
      "amount changes must not change the DNS question or payload");

    if (${signedProfileBuild}) {
      const typedDns = new Bip353Resolver();
      const arkRequest = {alias, amount_sats: 21000, network: "mutinynet", rail: "ark"};
      const bolt12Request = {alias, amount_sats: 2500, network: "bitcoin", rail: "bolt12"};
      const operatorPin = "03301078808e4f7bc0dadfe29e34b1df8eaf0108ef06b1722274075ebc107a127a";
      await typedDns.prepare_ark_handoff_async(arkRequest, "https://localhost", operatorPin).then(
        () => { throw new Error("browser accepted a private Ark ASP"); },
        error => check(error?.code === "InvalidRequest", "private Ark ASP must fail before lookup"),
      );
      await typedDns.prepare_bolt12_handoff_async(bolt12Request, "https://gateway.example.com").then(
        () => { throw new Error("browser accepted a mainnet BOLT12 DNS handoff"); },
        error => check(error?.code === "InvalidRequest", "BOLT12 mainnet must fail before lookup"),
      );
      check(dnsRequests.length === 4, "rejected handoff attempted a DNS lookup");
    }

    const chain = new ChainResolver();
    const registry = chain.local_registry;
    registry.add_profile(JSON.stringify(signed));
    const resolved = JSON.parse(await chain.resolve_alias("Alice@EXAMPLE.COM"));
    check(resolved.signature === signed.signature, "local profile serialization or alias lookup failed");

    const local = await chain.quote(alias, 1);
    check(local.status === "ok" && local.qr === "bitcoin:" + address + "?amount=0.00000001",
      "local quote did not preserve the one-satoshi amount");
    check(local.recipient.profile_signature_verified && !local.recipient.identifier_verified,
      "browser quote must distinguish profile signature from identifier verification");
    check(externalLookups === 0, "local registry caused an HTTPS profile lookup");

    if (${signedProfileBuild}) {
      const fixture = await (await fetchLocal("/signed-onchain-fixture")).json();
      registry.add_profile(JSON.stringify(fixture));
      const request = {alias: fixture.profile.alias, amount_sats: 1, network: "regtest", rail: "onchain"};
      const pin = fixture.profile.identity_pubkey;
      const handoff = await chain.prepare_profile_handoff_async(request, pin);
      const expected = "bitcoin:" + fixture.profile.methods[0].address + "?amount=0.00000001";
      check(handoff.payment_uri === expected && handoff.proof.source === "signed_profile" &&
        handoff.proof.identity_pubkey === pin, "pinned signed profile handoff differs from the fixture");
      await chain.prepare_profile_handoff_async(request, profile.identity_pubkey).then(
        () => { throw new Error("signed profile accepted the wrong identity pin"); },
        error => check(error?.code === "HandoffRejected", "expected a rejected identity pin"),
      );
      await chain.prepare_profile_handoff_async({...request, alias, network: "bitcoin"}, profile.identity_pubkey).then(
        () => { throw new Error("signed profile handoff accepted a method without ownership proof"); },
        error => check(error?.code === "HandoffRejected", "expected a rejected ownership proof"),
      );
      check(externalLookups === 0, "profile handoff made an unexpected HTTPS profile lookup");
      const vectors = await (await fetchLocal("/native-readiness-vectors")).json();
      for (const {request: candidate, paymentUri} of vectors) {
        const sdkUri = await chain.prepare_profile_handoff_async(candidate, pin).then(
          result => result.payment_uri,
          () => null,
        );
        check(sdkUri === paymentUri, "CLI/WASM handoff parity failed");
      }

      lightningFixture = await (await fetchLocal("/signed-lightning-fixture")).json();
      registry.add_profile(JSON.stringify(lightningFixture.signed));
      const lightning = lightningFixture.signed.profile;
      const lightningRequest = {alias: lightning.alias, amount_sats: 2500, network: "signet", rail: "lightning"};
      const invoice = await chain.prepare_lightning_handoff_async(
        lightningRequest, lightning.identity_pubkey, lightningFixture.receiver
      );
      check(invoice.payment_uri === lightningFixture.invoice && invoice.proof.source === "signed_profile",
        "browser did not return the verified Signet invoice");
      await chain.prepare_lightning_handoff_async(
        {...lightningRequest, network: "testnet"}, lightning.identity_pubkey, lightningFixture.receiver
      ).then(
        () => { throw new Error("browser accepted the wrong BOLT11 network"); },
        error => check(error?.code === "HandoffRejected", "expected a rejected BOLT11 network"),
      );
    }

    const resolvedQuote = await quote(alias, 1);
    check(resolvedQuote.status === "ok" && resolvedQuote.qr === local.qr,
      "HTTPS quote did not match the local quote");
    remote = {...signed, profile: {...profile, sequence: 2}};
    check((await quote(alias, 1)).status === "invalid_signature",
      "modified profile should fail signature verification");
    check(externalLookups === 2, "invalid signatures must not try another endpoint");

    remote = signed;
    previousSuffix = true;
    check((await quote(alias, 1)).status === "ok" && externalLookups === 4,
      "legacy .json endpoint should only be used after HTTP 404");

    let rejected = false;
    const privateCanary = ${JSON.stringify(privateCanary)};
    try {
      registry.add_profile(privateCanary);
    } catch (error) {
      rejected = true;
      check(!String(error).includes(privateCanary), "browser error exposed rejected input");
    }
    check(rejected, "malformed private input should be rejected");
    check(diagnosticMessages.every(message =>
      [address, signed.signature, privateCanary].every(marker => !message.includes(marker))),
      "browser diagnostics exposed address, profile data, or rejected private input");
    await fetchLocal("/result", {method: "POST", body: "ok"});
  } catch (error) {
    await fetchLocal("/result", {method: "POST", body: error.stack ?? String(error)});
  }
</script>`;

let report;
const result = new Promise((resolveResult) => { report = resolveResult; });
const server = createServer(async (request, response) => {
  try {
    if (request.url === "/result" && request.method === "POST") {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      report(Buffer.concat(chunks).toString());
      response.end();
      return;
    }
    if (request.url === "/") {
      response.setHeader("Content-Type", "text/html; charset=utf-8");
      response.end(html);
      return;
    }
    if (request.url === "/native-readiness-vectors") {
      response.setHeader("Content-Type", "application/json");
      response.end(JSON.stringify(nativeVectors));
      return;
    }
    const fixturePath = {
      "/signed-onchain-fixture": "sdk-signed-onchain.json",
      "/signed-lightning-fixture": "sdk-signed-lightning.json",
    }[request.url];
    if (signedProfileBuild && fixturePath) {
      response.setHeader("Content-Type", "application/json");
      response.end(await readFile(new URL("../../satspath-conformance/vectors/" + fixturePath, import.meta.url)));
      return;
    }
    const file = request.url.slice(1);
    assert.match(file, /^satspath_wasm(?:_bg)?\.(?:js|wasm)$/);
    response.setHeader("Content-Type", file.endsWith(".wasm") ? "application/wasm" : "text/javascript");
    response.end(await readFile(join(packageDir, file)));
  } catch {
    response.writeHead(404).end();
  }
});

let smokeFailed = false;
try {
  if (signedProfileBuild && nativeCli) {
    const fixtureUrl = new URL("../../satspath-conformance/vectors/sdk-signed-onchain.json", import.meta.url);
    const fixture = JSON.parse(await readFile(fixtureUrl, "utf8"));
    const env = { ...process.env, SATSPATH_DIR: join(browserHome, "registry") };
    const call = (args, input) => execFileSync(resolve(nativeCli), args, {
      env, input, encoding: "utf8", timeout: 10_000, stdio: ["pipe", "pipe", "pipe"],
    });
    const sender = join(browserHome, "sender.json");
    await writeFile(sender, JSON.stringify({ onchain: true, lightning: false }));
    await mkdir(env.SATSPATH_DIR);
    call(["import"], JSON.stringify(fixture));
    assert.throws(() => call(["import"], privateCanary), error => {
      assert.equal(error.status, 1);
      assert.ok(!error.stdout.includes(privateCanary) && !error.stderr.includes(privateCanary),
        "native CLI diagnostics exposed rejected input");
      return true;
    });
    const alias = fixture.profile.alias;
    const requests = [
      [alias, 1, "regtest", true],
      [alias.toUpperCase(), 1, "regtest", true],
      [`  ${alias.toUpperCase()}  `, 294, "regtest", true],
      [alias, 2_100_000_000_000_000, "regtest", true],
      [alias, 21_000, "bitcoin", false],
      [alias, 0, "regtest", false],
      [alias.replace("a", "\u0430"), 1, "regtest", false],
      [alias.replace("@", "\u200b@"), 1, "regtest", false],
    ];
    nativeVectors = requests.map(([alias, amount_sats, network, expected]) => {
      let paymentUri = null;
      try {
        const result = JSON.parse(call([
          "resolve-direct-handoffs", sender, "--recipient", alias, "--amount-sats", String(amount_sats),
          "--network", network, "--identity-pin", fixture.profile.identity_pubkey,
        ]));
        assert.ok(result.candidates.length <= 1);
        paymentUri = result.candidates[0]?.handoff.qr ?? null;
      } catch (error) {
        if (expected || error.status !== 1) throw error;
      }
      assert.equal(paymentUri !== null, expected, `native result for ${alias}, ${network}, ${amount_sats}`);
      return { request: { alias, amount_sats, network, rail: "onchain" }, paymentUri };
    });
  }
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const browser = spawn(chromium, [
    "--headless", "--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu",
    `--user-data-dir=${browserHome}`, `http://127.0.0.1:${server.address().port}/`,
  ], { stdio: ["ignore", "pipe", "pipe"] });
  let browserOutput = "";
  browser.stdout.setEncoding("utf8").on("data", (chunk) => {
    browserOutput = (browserOutput + chunk).slice(-4000);
  });
  let browserErrors = "";
  browser.stderr.setEncoding("utf8").on("data", (chunk) => {
    browserErrors = (browserErrors + chunk).slice(-4000);
  });
  const closed = once(browser, "exit");
  let timeout;
  try {
    const browserReport = await Promise.race([
      result,
      closed.then(([code]) => { throw new Error(`Chromium exited before reporting (${code})\n${browserErrors}`); }),
      new Promise((_, reject) => {
        timeout = setTimeout(() => reject(new Error(`browser SDK smoke test timed out\n${browserErrors}`)), 30_000);
      }),
    ]);
    assert.equal(browserReport, "ok");
  } finally {
    clearTimeout(timeout);
    if (browser.exitCode === null && browser.signalCode === null && browser.pid) {
      browser.kill();
      await closed;
    }
  }
  assert.ok(!browserOutput.includes(privateCanary) && !browserErrors.includes(privateCanary),
    "browser process diagnostics exposed rejected private input");
  const profileEntries = await readdir(browserHome, { recursive: true });
  assert.ok(!profileEntries.some(name => name.endsWith(".dmp")),
    "browser smoke unexpectedly generated a crash dump");
} catch (error) {
  smokeFailed = true;
  throw error;
} finally {
  server.closeAllConnections();
  server.close();
  try {
    // Chromium worker processes can still close files after the browser exits.
    await rm(browserHome, { recursive: true, force: true, maxRetries: 8, retryDelay: 50 });
  } catch (error) {
    if (!smokeFailed) throw new Error("Chromium profile cleanup failed", { cause: error });
    console.error("Chromium profile cleanup also failed", error);
  }
}

console.log("Compiled browser WASM resolved and quoted a signed profile through both transports.");
if (nativeVectors.length) console.log(`Native CLI and WASM agreed on ${nativeVectors.length} shared handoff vectors.`);
