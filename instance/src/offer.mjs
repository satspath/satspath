// BOLT12 offers that an alias can publish. Shared by the wallet and the alias service.
//
// A valid offer proves neither who owns it nor that its node is online: only its format, network and
// terms are checked here. BOLT12 text has no checksum, so a typo can still decode.
import { decodeOffer } from 'bolt12-utils'

export class OfferError extends Error {
  constructor(code) {
    super(code)
    this.name = 'OfferError'
    this.code = code
  }
}
const fail = (code) => {
  throw new OfferError(code)
}

const MAX_LENGTH = 4096
export const OFFER_MIN_LIFE_MS = 24 * 60 * 60_000

/**
 * @returns {{ offer: string, expiresAt: number | null, reusable: boolean, description: string | null,
 *   issuer: string | null, nodeId: string | null }} `expiresAt` in milliseconds. `reusable` means it has
 *   no fixed amount, currency or quantity, so it accepts any payment to a name.
 */
export function readOffer(value, now = Date.now()) {
  if (typeof value !== 'string' || value.length > MAX_LENGTH) fail('invalid_offer')
  const raw = value.trim().replace(/^lightning:/i, '')
  if (raw !== raw.toLowerCase() && raw !== raw.toUpperCase()) fail('invalid_offer')
  const text = raw.toLowerCase()
  if (!/^lno1[a-z0-9]+(?:\+\s*[a-z0-9]+)*$/.test(text)) fail('invalid_offer')
  const offer = text.replace(/\+\s*/g, '')
  let fields
  try {
    fields = decodeOffer(offer)
  } catch {
    fail('invalid_offer')
  }
  if (fields.chains && !fields.chains.some((chain) => chain.name === 'bitcoin')) fail('unsupported_network')
  const expiry = fields.absolute_expiry
  if (expiry !== undefined && expiry <= BigInt(Math.floor(now / 1000))) fail('offer_expired')
  return {
    offer,
    expiresAt: expiry === undefined ? null : Math.min(Number(expiry) * 1000, 8.64e15), // The last valid Date.
    reusable: fields.amount === undefined && fields.quantity_max === undefined && fields.currency === undefined,
    description: fields.description ?? null,
    issuer: fields.issuer ?? null,
    nodeId: fields.issuer_id ?? null,
  }
}
