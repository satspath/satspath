// Where Lightning payments go: the store's own LNbits, or a Lightning Address the owner already has.
// Invoices are created by that wallet, so this server never holds funds or a key that can spend them.
import { createHash } from 'node:crypto'
import ipaddr from 'ipaddr.js'
import bolt11 from 'light-bolt11-decoder'
import { AppError, fail, readJson } from './http.mjs'
import { isPublicIp } from './pinned-fetch.mjs'

export const MIN_MSAT = 1000
const MAX_MSAT = 1_000_000_000 // 1,000,000 sats per payment.
const EXPIRY_S = 600
const TIMEOUT_MS = 8000
const COMMENT_MAX = 140
const ADDRESS_RE = /^([a-z0-9._+-]{1,64})@((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9])$/

const sha256 = (text) => createHash('sha256').update(text, 'utf8').digest('hex')

/** The invoice must be live, for mainnet, for this amount and committed to this description. */
export function checkInvoice(invoice, msat, metadata, now = Date.now()) {
  try {
    const { sections, expiry } = bolt11.decode(invoice.toLowerCase())
    const value = (name) => sections.find((s) => s.name === name)?.value
    if (
      value('coin_network')?.bech32 === 'bc' &&
      value('amount') === String(msat) &&
      value('description_hash') === sha256(metadata) &&
      (value('timestamp') + (expiry ?? 3600)) * 1000 > now
    )
      return { invoice: invoice.toLowerCase(), hash: value('payment_hash') }
  } catch {
    // Reported below.
  }
  return fail('invalid_invoice', 502)
}

// ---------------------------------------------------------------------------
// LNbits

/** Plain http is fine inside the store's network. Over the internet it would leak the key. */
export function lnbitsUrl(value) {
  let url
  try {
    url = new URL(value)
  } catch {
    fail('lnbits_url')
  }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) fail('lnbits_url')
  const host = url.hostname.replace(/^\[|\]$/g, '')
  const local = ipaddr.isValid(host) ? !isPublicIp(host) : !host.includes('.') || /\.(local|lan|internal)$/.test(host)
  if (url.protocol === 'http:' && !local) fail('lnbits_https')
  return url.origin
}

export function createLnbits(fetchImpl = fetch) {
  const call = async ({ url, key }, path, body) => {
    let response
    try {
      response = await fetchImpl(url + path, {
        method: body ? 'POST' : 'GET',
        headers: { 'x-api-key': key, accept: 'application/json', ...(body && { 'content-type': 'application/json' }) },
        body: body && JSON.stringify(body),
        redirect: 'manual',
        signal: AbortSignal.timeout(TIMEOUT_MS),
      })
      if ([401, 403, 404].includes(response.status)) fail('lnbits_key', 502)
      const data = await readJson(response)
      if (!response.ok) throw new Error('status')
      return data
    } catch (error) {
      if (error instanceof AppError) throw error
      return fail('lnbits_unavailable', 502)
    }
  }
  return {
    /** LNbits only returns the wallet `id` to the admin key, which can spend. That key is refused. */
    async check(connection) {
      const wallet = await call(connection, '/api/v1/wallet')
      if (typeof wallet?.name !== 'string') fail('lnbits_unavailable', 502)
      if (wallet.id !== undefined) fail('lnbits_admin_key')
      return wallet.name
    },
    async invoice(connection, { msat, metadata, memo, alias }) {
      const data = await call(connection, '/api/v1/payments', {
        out: false,
        unit: 'sat',
        amount: msat / 1000,
        memo,
        unhashed_description: Buffer.from(metadata, 'utf8').toString('hex'),
        expiry: EXPIRY_S,
        extra: { tag: 'satspath', alias },
      })
      // `payment_request` is the name before LNbits 1.0.
      return checkInvoice(data.bolt11 ?? data.payment_request ?? '', msat, metadata)
    },
    isPaid: async (connection, hash) => (await call(connection, `/api/v1/payments/${hash}`)).paid === true,
  }
}

// ---------------------------------------------------------------------------
// LNURL-pay

export const parseAddress = (value, ownDomain) => {
  const match = typeof value === 'string' && ADDRESS_RE.exec(value.trim().toLowerCase())
  if (!match) fail('invalid_address_ln')
  // An alias that points at another alias here could loop.
  if (match[2] === ownDomain || match[2].endsWith('.' + ownDomain)) fail('own_domain')
  return match[0]
}

/** `publicFetch` must refuse private networks: anyone with an alias can choose these hosts. */
export function createAddresses(publicFetch) {
  const get = async (url) => {
    const response = await publicFetch(url, {
      headers: { accept: 'application/json' },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    })
    const data = await readJson(response, 32_000)
    if (response.status !== 200 || !data || data.status === 'ERROR') throw new Error('status')
    return data
  }
  /** The provider's own answer, unchanged: its invoices commit to the exact metadata text. */
  const resolve = async (address) => {
    try {
      const [user, host] = address.split('@')
      const pay = await get(`https://${host}/.well-known/lnurlp/${encodeURIComponent(user)}`)
      const callback = new URL(pay.callback)
      const metadata = JSON.parse(pay.metadata)
      if (
        pay.tag !== 'payRequest' ||
        callback.protocol !== 'https:' ||
        callback.username ||
        callback.password ||
        !Number.isSafeInteger(pay.minSendable) ||
        !Number.isSafeInteger(pay.maxSendable) ||
        pay.minSendable < 1 ||
        pay.maxSendable < pay.minSendable ||
        !Array.isArray(metadata) ||
        !metadata.some((entry) => entry?.[0] === 'text/plain') ||
        Object.values(pay.payerData ?? {}).some((field) => field?.mandatory)
      )
        throw new Error('payment')
      return pay
    } catch {
      return fail('address_unavailable', 502)
    }
  }
  return {
    resolve,
    async invoice(address, msat) {
      const pay = await resolve(address)
      if (msat < pay.minSendable || msat > pay.maxSendable) fail('invalid_amount')
      const url = new URL(pay.callback)
      url.searchParams.set('amount', String(msat))
      const data = await get(url.href).catch(() => fail('address_unavailable', 502))
      return checkInvoice(typeof data.pr === 'string' ? data.pr : '', msat, pay.metadata)
    },
  }
}

/** The LNURL-pay answer for an alias paid through the store's LNbits. */
export const storePayment = (alias, callback) => ({
  tag: 'payRequest',
  callback,
  minSendable: MIN_MSAT,
  maxSendable: MAX_MSAT,
  metadata: JSON.stringify([
    ['text/plain', `Pago a ${alias}`],
    ['text/identifier', alias],
  ]),
  commentAllowed: COMMENT_MAX,
})

/** LNbits works in whole sats. */
export const parseMsat = (value) => {
  const msat = /^\d{1,13}$/.test(value ?? '') ? Number(value) : 0
  if (msat < MIN_MSAT || msat > MAX_MSAT || msat % 1000) fail('invalid_amount')
  return msat
}
export const parseComment = (value) => {
  const comment = (value ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim()
  if (comment.length > COMMENT_MAX) fail('invalid_comment')
  return comment
}
