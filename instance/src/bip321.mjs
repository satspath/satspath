// BIP-321 payment instructions: bitcoin:<address>?lno=<offer>&lightning=<invoice>
//
// paymentUri() writes a URI and parsePaymentUri() reads one. Both are strict: a wallet may tolerate a
// bad instruction next to a good one, but SatsPath must never write or accept one.
// dnsPaymentUri() is the subset that may live in DNS: only what can be paid many times.
import { Address, NETWORK } from '@scure/btc-signer'
import bolt11 from 'light-bolt11-decoder'
import { OfferError, readOffer } from './offer.mjs'

export class PaymentUriError extends Error {
  constructor(code) {
    super(code)
    this.name = 'PaymentUriError'
    this.code = code
  }
}
const fail = (code) => {
  throw new PaymentUriError(code)
}

const checkAddress = (address) => {
  try {
    // Throws on any other network and on a bad checksum.
    Address(NETWORK).decode(address)
    return address
  } catch {
    return fail('invalid_address')
  }
}

const checkOffer = (offer, now) => {
  try {
    return readOffer(offer, now).offer
  } catch (error) {
    return fail(error instanceof OfferError ? error.code : 'invalid_offer')
  }
}

const checkInvoice = (invoice, now) => {
  let decoded
  try {
    if (!/^lnbc/i.test(invoice)) throw new Error('prefix')
    decoded = bolt11.decode(invoice.toLowerCase())
  } catch {
    return fail('invalid_invoice')
  }
  const section = (name) => decoded.sections.find((s) => s.name === name)?.value
  if (section('coin_network')?.bech32 !== 'bc' || !section('payment_hash')) fail('invalid_invoice')
  if ((section('timestamp') + (decoded.expiry ?? 3600)) * 1000 <= now) fail('invoice_expired')
  return invoice.toLowerCase()
}

/**
 * @typedef {{ onchain?: string, bolt12?: string, bolt11?: string, label?: string, message?: string }} PaymentInstructions
 * @param {PaymentInstructions} instructions
 */
export function paymentUri({ onchain, bolt12, bolt11, label, message }, now = Date.now()) {
  if (!onchain && !bolt12 && !bolt11) fail('no_instructions')
  const params = [
    bolt12 && ['lno', checkOffer(bolt12, now)],
    bolt11 && ['lightning', checkInvoice(bolt11, now)],
    label && ['label', encodeURIComponent(label)],
    message && ['message', encodeURIComponent(message)],
  ].filter(Boolean)
  const query = params.map((pair) => pair.join('=')).join('&')
  return 'bitcoin:' + (onchain ? checkAddress(onchain) : '') + (query && '?' + query)
}

/** The URI for the DNS record of an alias. An invoice is paid once and expires, so it is refused. */
export function dnsPaymentUri({ onchain, bolt12, ...rest }, now = Date.now()) {
  if (Object.values(rest).some((value) => value !== undefined)) fail('not_reusable')
  const uri = paymentUri({ onchain, bolt12 }, now)
  // One TXT record holds it, in strings of 255 bytes. Cloudflare allows 2048 characters per record.
  if (uri.length > MAX_DNS_URI) fail('uri_too_long')
  return uri
}
export const MAX_DNS_URI = 2000
// Room for a taproot address, so adding one later cannot make the record too long.
export const LONGEST_ADDRESS = 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr'

const ONCE = ['amount', 'label', 'message', 'pop']

/**
 * The syntax alone: address part and decoded parameters, with keys in lowercase and in order.
 * Refuses what BIP-321 calls invalid: repeated single-use keys and unknown `req-` ones.
 * @returns {{ address: string, params: [string, string][] }}
 */
export function splitPaymentUri(uri) {
  const match = typeof uri === 'string' && /^bitcoin:([a-z0-9]*)(?:\?([^#\s]*))?$/i.exec(uri)
  if (!match) fail('invalid_uri')
  const params = (match[2] ?? '')
    .split('&')
    .filter(Boolean)
    .map((pair) => {
      const at = pair.indexOf('=')
      const [key, value] = at < 0 ? [pair, ''] : [pair.slice(0, at), pair.slice(at + 1)]
      try {
        return [key.toLowerCase(), decodeURIComponent(value)]
      } catch {
        return fail('invalid_uri')
      }
    })
  if (params.some(([key]) => key.startsWith('req-'))) fail('unsupported_requirement')
  for (const key of ONCE) if (params.filter(([k]) => k === key).length > 1) fail('invalid_uri')
  return { address: match[1], params }
}

/**
 * Reads and checks the instructions SatsPath knows. Other parameters are listed in `other`, so a new
 * kind of instruction does not break an old reader.
 * @returns {PaymentInstructions & { amount?: string, other: [string, string][] }}
 */
export function parsePaymentUri(uri, now = Date.now()) {
  const { address, params } = splitPaymentUri(uri)
  const result = { other: [] }
  if (address) {
    const segwitQr = address === address.toUpperCase() && /^BC1/.test(address)
    result.onchain = checkAddress(segwitQr ? address.toLowerCase() : address)
  }
  const names = { lno: 'bolt12', lightning: 'bolt11', amount: 'amount', label: 'label', message: 'message' }
  const checks = { lno: checkOffer, lightning: checkInvoice }
  for (const [key, value] of params) {
    // BIP-321 allows several instructions of one kind. The first is used and the rest are kept.
    if (!Object.hasOwn(names, key) || result[names[key]] !== undefined) result.other.push([key, value])
    else result[names[key]] = checks[key] ? checks[key](value, now) : value
  }
  if (result.amount !== undefined && !/^(?:\d+(?:\.\d{0,8})?|\.\d{1,8})$/.test(result.amount)) fail('invalid_uri')
  if (!result.onchain && !result.bolt12 && !result.bolt11 && !result.other.length) fail('no_instructions')
  return result
}
