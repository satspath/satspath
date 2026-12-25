// The HTTP side: panel API, payment page and LNURL-pay.
import { readFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { extname } from 'node:path'
import { bech32 } from '@scure/base'
import { Address, NETWORK } from '@scure/btc-signer'
import QRCode from 'qrcode'
import { createAuth } from './auth.mjs'
import { PaymentUriError, paymentUri } from './bip321.mjs'
import { DnsError } from './bip353-dns.mjs'
import { createDns, desiredRecord, findZone, liveOffer } from './dns.mjs'
import { AppError, fail, rateLimiter, readJson } from './http.mjs'
import {
  createAddresses,
  createLnbits,
  lnbitsUrl,
  MIN_MSAT,
  parseAddress,
  parseComment,
  parseMsat,
  storePayment,
} from './lightning.mjs'
import { OfferError, readOffer } from './offer.mjs'
import { lanAddress } from './lan.mjs'
import { pinnedFetch } from './pinned-fetch.mjs'

const NAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
const MAX_BODY = 16_384
const COOKIE = 'satspath_session'

const asset = (path, type) => ({ path: new URL(path, import.meta.url), type })
const FILES = {
  '/': asset('../public/index.html', 'text/html'),
  '/app.js': asset('../public/app.js', 'text/javascript'),
  '/ui.js': asset('../public/ui.js', 'text/javascript'),
  '/pay.js': asset('../public/pay.js', 'text/javascript'),
  '/style.css': asset('../public/style.css', 'text/css'),
  '/webauthn.js': {
    path: new URL('../dist/bundle/index.umd.min.js', import.meta.resolve('@simplewebauthn/browser')),
    type: 'text/javascript',
  },
}
const PAY_PAGE = asset('../public/pay.html', 'text/html')

const SECURITY = {
  'content-security-policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'cross-origin-opener-policy': 'same-origin',
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
}

/**
 * @param {{ store: any, publicUrl: string, domain: string, trustProxy?: boolean, fetchImpl?: typeof fetch,
 *   local?: boolean, lan?: () => Promise<string | null>, publicFetch?: typeof pinnedFetch, publisher?: any, verifyDns?: (alias: string) => Promise<any>, now?: () => number }} options
 */
export function createApp({
  store,
  publicUrl,
  domain,
  local = false,
  lan = lanAddress,
  trustProxy = false,
  fetchImpl = fetch,
  publicFetch = pinnedFetch,
  publisher,
  verifyDns,
  now = Date.now,
}) {
  const site = new URL(publicUrl)
  const auth = createAuth({ store, origin: site.origin, rpId: site.hostname, now })
  const lnbits = createLnbits(fetchImpl)
  const addresses = createAddresses(publicFetch)
  const dns = createDns({ store, domain, local, publisher, now })
  const limit = rateLimiter(now)
  const full = (name) => `${name}@${domain}`
  const lnurlpUrl = (name) => `${site.origin}/.well-known/lnurlp/${name}`
  const audit = (user, action, alias, detail) => store.audit(user?.id ?? null, action, alias, detail, now())

  /** Where payers open the payment page. Other devices cannot reach `localhost`. */
  let payOrigin = site.origin
  const findPayOrigin = async () => {
    const address = local && (await lan())
    payOrigin = address ? `http://${address}:${site.port || 80}` : site.origin
  }

  // Passkeys belong to the host they were made on. After moving, the admin needs a new one.
  if (store.setting('host') === undefined) store.setSetting('host', site.hostname)
  const moved = () => store.setting('host') !== site.hostname

  const adminExists = () => Boolean(store.get("SELECT 1 FROM users WHERE role = 'admin'"))

  /**
   * A new local instance is claimed by opening it on its own computer, without a link. The socket must
   * be this computer's, and the Host must be ours so that another site cannot read the answer.
   */
  let ownToken
  const claimHere = (req) => {
    const here = ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress)
    if (!local || trustProxy || !here || req.headers.host !== site.host || adminExists()) return null
    try {
      auth.link(ownToken)
    } catch {
      ownToken = auth.createLink(null, 1)
    }
    return ownToken
  }

  // -------------------------------------------------------------------------
  // Aliases

  const newName = (value) => {
    const name = String(value ?? '')
      .trim()
      .toLowerCase()
    if (!NAME_RE.test(name)) fail('invalid_name')
    if (store.alias(name)) fail('name_taken', 409)
    return name
  }

  const view = (alias) => {
    const owner = store.get('SELECT name, role FROM users WHERE id = ?', alias.owner_id)
    return {
      name: alias.name,
      address: full(alias.name),
      lightning: alias.lightning,
      onchain: alias.onchain,
      offer: alias.offer,
      publishOnchain: alias.publish_onchain,
      enabled: alias.enabled,
      dns: alias.dns,
      owner: owner.name,
      shared: owner.role === 'member',
      invited: Boolean(store.get('SELECT 1 FROM links WHERE alias = ? AND expires > ?', alias.name, now())),
      payUrl: `${payOrigin}/pay/${alias.name}`,
    }
  }

  /** The admin manages every alias. Anyone else only their own. */
  const ownAlias = (user, name) => {
    const alias = store.alias(name)
    if (!alias || (user.role !== 'admin' && alias.owner_id !== user.id)) fail('not_found', 404)
    return alias
  }

  const checkOnchain = (value) => {
    const address = String(value ?? '').trim()
    if (!address) return null
    const plain = /^BC1[0-9A-Z]+$/.test(address) ? address.toLowerCase() : address
    try {
      Address(NETWORK).decode(plain)
      return plain
    } catch {
      return fail('invalid_address_btc')
    }
  }
  const checkOffer = (value) => {
    if (!String(value ?? '').trim()) return null
    const offer = readOffer(value, now())
    if (!offer.reusable) fail('offer_fixed')
    return offer.offer
  }
  const checkLightning = async (next, previous) => {
    if (next?.kind === 'none') return { kind: 'none' }
    if (next?.kind === 'store') {
      if (!store.setting('lnbits')) fail('lnbits_missing')
      return { kind: 'store' }
    }
    if (next?.kind !== 'address') fail('invalid_lightning')
    const address = parseAddress(next.address, domain)
    if (previous.address !== address) await addresses.resolve(address)
    return { kind: 'address', address }
  }

  const updateAlias = async (user, name, body) => {
    const before = ownAlias(user, name)
    // The person using a shared alias decides where it pays. The admin can take it back instead.
    if (before.owner_id !== user.id) fail('shared_alias', 403)
    const lightning = await checkLightning(body.lightning, before.lightning)
    const next = {
      ...before,
      lightning,
      onchain: checkOnchain(body.onchain),
      offer: checkOffer(body.offer),
      publish_onchain: body.publishOnchain === true,
      enabled: body.enabled !== false,
    }
    // A URI too long for the DNS is refused before anything changes.
    desiredRecord({ ...next, enabled: true })
    // The checks above wait for the network, so access is read again.
    auth.stillOpen(user)
    if (ownAlias(user, name).owner_id !== before.owner_id) fail('shared_alias', 403)
    store.saveAlias(next)
    const routes = ({ lightning, onchain, offer, publish_onchain, enabled }) => ({
      lightning,
      onchain,
      offer,
      publish_onchain,
      enabled,
    })
    audit(user, 'update', name, { before: routes(before), after: routes(next) })
    await dns.sync(name)
    return view(store.alias(name))
  }

  /** Back to the admin, with none of the other person's destinations. */
  const takeBack = async (user, name) => {
    const alias = ownAlias(user, name)
    store.run('DELETE FROM links WHERE alias = ?', name)
    if (alias.owner_id !== user.id) {
      store.saveAlias({
        ...alias,
        owner_id: user.id,
        lightning: { kind: store.setting('lnbits') ? 'store' : 'none' },
        onchain: null,
        offer: null,
        publish_onchain: false,
      })
      if (!store.aliases(alias.owner_id).length)
        store.run("DELETE FROM users WHERE id = ? AND role = 'member'", alias.owner_id)
      audit(user, 'take_back', name)
      await dns.sync(name)
    }
    return view(store.alias(name))
  }

  const removeAlias = async (user, name) => {
    const alias = ownAlias(user, name)
    if (alias.owner_id !== user.id) fail('shared_alias', 403)
    store.saveAlias({ ...alias, enabled: false })
    const result = await dns.sync(name)
    // Forgetting the alias would also forget that its record still sends payments somewhere.
    if (result.state === 'error') fail('dns_unavailable', 502)
    store.run('DELETE FROM aliases WHERE name = ?', name)
    audit(user, 'delete', name)
    return { record: ['remove', 'busy'].includes(result.state) ? result.record : null }
  }

  /** Looks at the alias from the outside, as a payer would. */
  const checkAlias = async (alias) => {
    const lightning = async () => {
      if (alias.lightning.kind === 'none' || !alias.enabled) return 'off'
      try {
        if (alias.lightning.kind === 'store') await lnbits.check(store.setting('lnbits') ?? fail('lnbits_missing'))
        else await addresses.resolve(alias.lightning.address)
        return 'ok'
      } catch (error) {
        return error.code ?? 'lightning_unavailable'
      }
    }
    const web = async () => {
      if (local) return 'local'
      if (alias.lightning.kind === 'none' || !alias.enabled) return 'off'
      try {
        const response = await publicFetch(`https://${domain}/.well-known/lnurlp/${alias.name}`, {
          headers: { accept: 'application/json' },
          signal: AbortSignal.timeout(8000),
        })
        const [seen, ours] = [await readJson(response), await lnurlPay(alias)]
        return seen.callback === ours.callback ? 'ok' : 'web_other'
      } catch {
        return 'web_unreachable'
      }
    }
    const record = async () => {
      if (local) return 'off'
      const value = desiredValue(alias)
      if (!verifyDns) return 'dns_unchecked'
      const seen = await verifyDns(full(alias.name)).catch(() => ({ ok: false, code: 'unavailable' }))
      if (!value && seen.code === 'missing') {
        if (alias.dns.state === 'remove') store.saveDns(alias.name, { state: 'none' })
        return 'off'
      }
      if (!value) return seen.ok ? 'dns_leftover' : 'off'
      if (seen.ok) return seen.uri === value ? 'ok' : 'dns_other'
      return seen.code === 'missing' ? 'dns_missing' : seen.code === 'dnssec_invalid' ? 'dnssec_missing' : 'dns_unavailable'
    }
    const [a, b, c] = await Promise.all([lightning(), web(), record()])
    return { lightning: a, web: b, dns: c }
  }
  const desiredValue = (alias) => alias.dns.value ?? null

  // -------------------------------------------------------------------------
  // Payments, open to anyone

  const payable = (name) => {
    const alias = store.alias(String(name).toLowerCase())
    if (!alias?.enabled) fail('not_found', 404)
    return alias
  }
  const lnurlPay = async (alias) => {
    if (alias.lightning.kind === 'address') return addresses.resolve(alias.lightning.address)
    if (alias.lightning.kind !== 'store' || !store.setting('lnbits')) fail('lightning_unavailable', 404)
    return storePayment(full(alias.name), `${lnurlpUrl(alias.name)}/callback`)
  }
  const createInvoice = async (alias, msat, comment = '') => {
    if (alias.lightning.kind === 'address') return addresses.invoice(alias.lightning.address, msat)
    const { metadata } = await lnurlPay(alias)
    const memo = full(alias.name) + (comment && `: ${comment}`)
    const made = await lnbits.invoice(store.setting('lnbits'), { msat, metadata, memo, alias: full(alias.name) })
    store.run('INSERT OR REPLACE INTO invoices VALUES (?, ?, ?)', made.hash, alias.name, now() + 24 * 60 * 60_000)
    return made
  }
  const qr = (text) => QRCode.toDataURL(text, { margin: 2, width: 480, errorCorrectionLevel: 'M' })

  const payInfo = async (alias) => {
    const lightning = await lnurlPay(alias).catch(() => null)
    const offer = liveOffer(alias.offer)
    // Wallets refuse LNURL without https, so a local instance only offers codes with an amount.
    const lnurl = lightning && !local && bech32.encode('lnurl', bech32.toWords(Buffer.from(lnurlpUrl(alias.name))), 2000)
    return {
      address: full(alias.name),
      lightning: lightning && {
        min: Math.ceil(lightning.minSendable / 1000),
        max: Math.floor(lightning.maxSendable / 1000),
        ...(lnurl && { uri: `lightning:${lnurl.toUpperCase()}`, qr: await qr(`lightning:${lnurl.toUpperCase()}`) }),
      },
      onchain: alias.onchain && {
        address: alias.onchain,
        uri: `bitcoin:${alias.onchain}`,
        qr: await qr(`bitcoin:${alias.onchain}`),
      },
      bolt12: offer && { offer, uri: paymentUri({ bolt12: offer }), qr: await qr(paymentUri({ bolt12: offer })) },
    }
  }
  /** One code for all: wallets with Lightning use the invoice, or the offer without one. The rest use the address. */
  const payRequest = async (alias, sats) => {
    if (!Number.isSafeInteger(sats) || sats < 1 || sats > 2_100_000_000_000_000) fail('invalid_amount')
    let made = null
    let problem = null
    if (alias.lightning.kind !== 'none')
      try {
        made = await createInvoice(alias, parseMsat(String(sats * 1000)))
      } catch (error) {
        problem = error.code ?? 'lightning_unavailable'
      }
    // Below 546 sats many wallets refuse to send on-chain.
    const onchain = alias.onchain && sats >= 546 ? alias.onchain : undefined
    const bolt12 = made ? undefined : liveOffer(alias.offer)
    if (!made && !onchain && !bolt12) fail(problem ?? 'invalid_amount', 502)
    const btc = `${Math.floor(sats / 1e8)}.${String(sats % 1e8).padStart(8, '0')}`
    const uri =
      onchain || bolt12
        ? `bitcoin:${onchain ?? ''}?amount=${btc}` + (made ? `&lightning=${made.invoice}` : bolt12 ? `&lno=${bolt12}` : '')
        : `lightning:${made.invoice}`
    return {
      uri,
      qr: await qr(uri),
      invoice: made?.invoice ?? null,
      onchain: onchain ?? null,
      offer: bolt12 ?? null,
      hash: made && alias.lightning.kind === 'store' ? made.hash : null,
    }
  }

  // -------------------------------------------------------------------------
  // Panel API. Each entry: who may call it, then what it does.

  const PUBLIC = 'public'
  const USER = 'user'
  const ADMIN = 'admin'
  /** `fresh` asks for the passkey again if it was last used more than five minutes ago. */
  const api = {
    'GET /api/me': [PUBLIC, false, ({ user, req }) => ({
      domain,
      claim: claimHere(req),
      local,
      panel: site.origin,
      ready: adminExists(),
      user: user && { name: user.name, role: user.role },
      ...(user && { lnbits: Boolean(store.setting('lnbits')), dns: dns.connected() }),
      ...(user?.role === 'admin' && {
        lnbitsUrl: store.setting('lnbits')?.url ?? null,
        lnbitsWallet: store.setting('lnbits')?.wallet ?? null,
        zone: store.setting('cloudflare')?.zone ?? null,
      }),
    })],

    'POST /api/link': [PUBLIC, false, ({ body }) => {
      const { alias } = auth.link(body.token)
      return { alias, address: alias && full(alias), recovery: !alias && adminExists() }
    }],
    'POST /api/claim/start': [PUBLIC, false, async ({ body }) => {
      const { alias } = auth.link(body.token)
      const name = alias ?? (adminExists() ? null : newName(body.name))
      return auth.registerOptions({ kind: 'claim', link: body.token, label: name ? full(name) : domain })
    }],
    'POST /api/claim/finish': [PUBLIC, false, async ({ body, signIn }) => {
      const { flow, credential } = await auth.verifyRegistration('claim', body.flow, body.response)
      // From here to the end nothing waits, so the link and the name are used exactly once.
      const { alias } = auth.link(flow.link)
      const admin = store.get("SELECT * FROM users WHERE role = 'admin'")
      let userId
      if (alias) {
        const row = store.alias(alias)
        if (row.owner_id !== admin?.id) fail('invalid_link', 404)
        userId = auth.addUser(flow.label, 'member')
        store.saveAlias({ ...row, owner_id: userId })
      } else if (admin) {
        // Recovery from the server's console: a new passkey replaces the ones that were lost.
        userId = admin.id
        store.run('DELETE FROM credentials WHERE user_id = ?', userId)
        store.run('DELETE FROM sessions WHERE user_id = ?', userId)
        store.setSetting('host', site.hostname)
      } else {
        const name = newName(flow.label.split('@')[0])
        userId = auth.addUser(flow.label, 'admin')
        store.addAlias(name, userId, { kind: 'none' }, now())
      }
      auth.useLink(flow.link)
      auth.addCredential(userId, credential)
      audit({ id: userId }, 'claim', alias)
      signIn(auth.startSession(userId))
      return {}
    }],

    'POST /api/login/start': [PUBLIC, false, () => auth.loginOptions()],
    'POST /api/login/finish': [PUBLIC, false, async ({ body, session, signIn }) => {
      const value = await auth.login(body.flow, body.response, session)
      if (value) signIn(value)
      return {}
    }],
    'POST /api/logout': [USER, false, ({ session, signIn }) => {
      auth.endSession(session)
      signIn('')
      return {}
    }],
    'POST /api/passkeys/start': [USER, true, ({ user }) => auth.registerOptions({ kind: 'add', user, label: user.name })],
    'POST /api/passkeys/finish': [USER, true, async ({ user, session, body }) => {
      const { flow, credential } = await auth.verifyRegistration('add', body.flow, body.response)
      if (flow.userId !== user.id) fail('passkey_failed', 403)
      auth.stillOpen(session)
      auth.addCredential(user.id, credential)
      audit(user, 'add_passkey')
      return {}
    }],

    'GET /api/aliases': [USER, false, async ({ user }) => {
      await findPayOrigin()
      return { aliases: store.aliases(user.role === 'admin' ? undefined : user.id).map(view) }
    }],
    'POST /api/aliases': [ADMIN, false, ({ user, body }) => {
      const name = newName(body.name)
      store.addAlias(name, user.id, { kind: store.setting('lnbits') ? 'store' : 'none' }, now())
      audit(user, 'create', name)
      return view(store.alias(name))
    }],
    'POST /api/aliases/:name': [USER, true, ({ user, name, body }) => updateAlias(user, name, body)],
    'POST /api/aliases/:name/check': [USER, false, ({ user, name }) => checkAlias(ownAlias(user, name))],
    'POST /api/aliases/:name/sync': [USER, false, async ({ user, name }) => {
      ownAlias(user, name)
      await dns.sync(name)
      return view(store.alias(name))
    }],
    'POST /api/aliases/:name/share': [ADMIN, true, ({ user, name }) => {
      if (ownAlias(user, name).owner_id !== user.id) fail('shared_alias', 403)
      audit(user, 'share', name)
      return { url: `${site.origin}/#claim=${auth.createLink(name)}` }
    }],
    'POST /api/aliases/:name/take-back': [ADMIN, true, ({ user, name }) => takeBack(user, name)],
    'POST /api/aliases/:name/delete': [ADMIN, true, ({ user, name }) => removeAlias(user, name)],

    'POST /api/lnbits': [ADMIN, true, async ({ user, body }) => {
      const key = String(body.key ?? '').trim()
      if (!/^[0-9a-zA-Z_-]{16,128}$/.test(key)) fail('lnbits_key')
      const connection = { url: lnbitsUrl(String(body.url ?? '').trim()), key }
      const wallet = await lnbits.check(connection)
      auth.stillOpen(user)
      store.setSetting('lnbits', { ...connection, wallet })
      audit(user, 'connect_lnbits', null, { url: connection.url })
      // The aliases that were waiting for a wallet start receiving with it.
      for (const alias of store.aliases(user.id))
        if (alias.lightning.kind === 'none' && !alias.onchain && !alias.offer)
          store.saveAlias({ ...alias, lightning: { kind: 'store' } })
      return { wallet }
    }],
    'POST /api/lnbits/remove': [ADMIN, true, ({ user }) => {
      store.setSetting('lnbits', null)
      audit(user, 'disconnect_lnbits')
      return {}
    }],
    'POST /api/dns': [ADMIN, true, async ({ user, body }) => {
      const token = String(body.token ?? '').trim()
      if (!/^[0-9a-zA-Z_-]{20,200}$/.test(token)) fail('dns_token')
      const { zoneId, zone } = await findZone(domain, token, fetchImpl)
      auth.stillOpen(user)
      store.setSetting('cloudflare', { zoneId, token, zone })
      audit(user, 'connect_dns', null, { zone })
      for (const alias of store.aliases()) await dns.sync(alias.name)
      return { zone }
    }],
    'POST /api/dns/remove': [ADMIN, true, ({ user }) => {
      store.setSetting('cloudflare', null)
      audit(user, 'disconnect_dns')
      return {}
    }],
  }
  const routes = Object.entries(api).map(([key, value]) => {
    const [method, path] = key.split(' ')
    return { method, pattern: new RegExp(`^${path.replace(':name', '([a-z0-9-]{1,63})')}$`), value }
  })

  // -------------------------------------------------------------------------
  // HTTP

  const send = (res, status, body, headers = {}) => {
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      ...SECURITY,
      ...headers,
    })
    res.end(JSON.stringify(body))
  }
  const sendFile = async (res, { path, type }) => {
    const body = await readFile(path)
    res.writeHead(200, { 'content-type': `${type}; charset=utf-8`, 'cache-control': 'no-cache', ...SECURITY })
    res.end(body)
  }
  const readBody = async (req) => {
    if (!req.headers['content-type']?.startsWith('application/json')) fail('json_only', 415)
    let size = 0
    const parts = []
    for await (const part of req) {
      size += part.length
      if (size > MAX_BODY) fail('too_large', 413)
      parts.push(part)
    }
    try {
      const body = JSON.parse(Buffer.concat(parts).toString('utf8') || '{}')
      if (body && typeof body === 'object' && !Array.isArray(body)) return body
    } catch {
      // Reported below.
    }
    return fail('bad_json')
  }
  /** Behind our own proxy, the last entry is the one it added. */
  const clientIp = (req) =>
    (trustProxy && req.headers['x-forwarded-for']?.split(',').at(-1).trim()) || req.socket.remoteAddress
  const cookie = (req) =>
    req.headers.cookie
      ?.split(/;\s*/)
      .find((part) => part.startsWith(COOKIE + '='))
      ?.slice(COOKIE.length + 1)
  const secure = site.protocol === 'https:' ? '; Secure' : ''

  async function handleApi(req, res, path, ip) {
    limit(`api:${ip}`, 240)
    const route = routes.find((r) => r.method === req.method && r.pattern.test(path)) ?? fail('not_found', 404)
    const [role, fresh, run] = route.value
    if (req.method === 'POST') {
      // The browser always sends it. Together with the strict cookie, other sites cannot act for the user.
      if (req.headers.origin !== site.origin) fail('origin', 403)
      limit(`write:${ip}`, 60)
    }
    const session = auth.session(cookie(req))
    if (role !== PUBLIC && !session) fail('login', 401)
    if (role === ADMIN && session.role !== 'admin') fail('forbidden', 403)
    if (fresh && !auth.isFresh(session)) fail('confirm', 401)
    const headers = {}
    const signIn = (value) => {
      headers['set-cookie'] =
        `${COOKIE}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${value ? 43200 : 0}${secure}`
    }
    const body = req.method === 'POST' ? await readBody(req) : {}
    if (session) auth.stillOpen(session)
    const [, name] = route.pattern.exec(path)
    send(res, 200, (await run({ user: session, session, body, name, signIn, req })) ?? {}, headers)
  }

  async function handleLnurl(res, path, url, ip) {
    const [, name, callback] = /^\/\.well-known\/lnurlp\/([^/]{1,63})(\/callback)?$/.exec(path) ?? []
    const open = { 'access-control-allow-origin': '*' }
    try {
      limit(`pay:${ip}`, 60)
      const alias = payable(name)
      if (!callback) return send(res, 200, await lnurlPay(alias), open)
      if (alias.lightning.kind !== 'store') fail('not_found', 404)
      const msat = parseMsat(url.searchParams.get('amount'))
      const { invoice } = await createInvoice(alias, msat, parseComment(url.searchParams.get('comment')))
      return send(res, 200, { pr: invoice, routes: [] }, open)
    } catch (error) {
      if (!(error instanceof AppError)) console.error('lnurlp:', error?.code ?? error?.name)
      const reason =
        { invalid_amount: `Amount must be whole sats, at least ${MIN_MSAT} msat`, invalid_comment: 'Comment too long' }[
          error.code
        ] ?? 'Lightning address unavailable'
      // Some wallets only read the reason when the status is 200.
      return send(res, 200, { status: 'ERROR', reason }, open)
    }
  }

  async function handlePay(req, res, path, ip) {
    limit(`pay:${ip}`, 60)
    const [, name, action, hash] =
      /^\/api\/pay\/([a-z0-9-]{1,63})(?:\/(request|status)(?:\/([0-9a-f]{64}))?)?$/.exec(path) ?? fail('not_found', 404)
    const alias = payable(name)
    if (!action && req.method === 'GET') return send(res, 200, await payInfo(alias))
    if (action === 'request' && !hash && req.method === 'POST') {
      return send(res, 200, await payRequest(alias, (await readBody(req)).sats))
    }
    if (action === 'status' && hash && req.method === 'GET') {
      // Only invoices made here, so this cannot be used to look into the store's wallet.
      if (!store.get('SELECT 1 FROM invoices WHERE hash = ? AND alias = ?', hash, alias.name)) fail('not_found', 404)
      return send(res, 200, { paid: await lnbits.isPaid(store.setting('lnbits') ?? fail('lnbits_missing'), hash) })
    }
    return fail('not_found', 404)
  }

  async function handle(req, res) {
    try {
      const url = new URL(req.url, site.origin)
      const path = url.pathname
      const ip = clientIp(req)
      if (path === '/health') return send(res, 200, { ok: true })
      if (path.startsWith('/.well-known/lnurlp/') && req.method === 'GET') return await handleLnurl(res, path, url, ip)
      if (path.startsWith('/api/pay/')) return await handlePay(req, res, path, ip)
      if (path.startsWith('/api/')) return await handleApi(req, res, path, ip)
      if (req.method !== 'GET') fail('not_found', 404)
      if (/^\/pay\/[a-z0-9-]{1,63}$/.test(path)) return await sendFile(res, PAY_PAGE)
      if (Object.hasOwn(FILES, path)) return await sendFile(res, FILES[path])
      return fail('not_found', 404)
    } catch (error) {
      if (res.headersSent) return res.destroy()
      if (error instanceof AppError) return send(res, error.status, { error: error.code })
      if ([OfferError, PaymentUriError, DnsError].some((kind) => error instanceof kind)) return send(res, 400, { error: error.code })
      // The message could carry a key or an address, so only its kind is logged.
      console.error('error:', error?.name, error?.code ?? '')
      return send(res, 500, { error: 'internal' })
    }
  }

  return {
    server: createServer({ requestTimeout: 30_000, headersTimeout: 10_000 }, (req, res) => void handle(req, res)),
    dns,
    needsSetup: () => !adminExists() || moved(),
    setupLink: () => `${site.origin}/#claim=${auth.createLink(null, 1)}`,
  }
}
