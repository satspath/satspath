// DNS side of BIP-353: writes one TXT per alias and checks what the public DNS serves.
//
// Publishers share one interface: getRecord, createRecord, updateRecord, deleteRecord. Verification
// is separate because it never trusts the provider's API or a remote resolver.

export const recordName = (alias) => alias.replace('@', '.user._bitcoin-payment.')

export class DnsError extends Error {
  constructor(code) {
    super(code)
    this.name = 'DnsError'
    this.code = code
  }
}

/** Marks our records at the provider, so a record made by anything else is never edited. */
const OWNER = 'satspath-bip353'
export const MIN_TTL = 60
export const MAX_TTL = 300
const TIMEOUT_MS = 10_000

const joinTxt = (content) =>
  typeof content !== 'string'
    ? ''
    : content.startsWith('"')
      ? [...content.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1].replace(/\\(.)/g, '$1')).join('')
      : content

/** Each character-string holds at most 255 bytes. Payment URIs are ASCII. */
const splitTxt = (value) => {
  if (!/^[\x21\x23-\x5b\x5d-\x7e]+$/.test(value)) throw new DnsError('invalid_value')
  return value
    .match(/.{1,255}/g)
    .map((part) => `"${part}"`)
    .join(' ')
}

/**
 * Cloudflare, where satspath.com is hosted. The token only needs DNS edit on that zone.
 * @param {{ zoneId: string, token: string, ttl?: number, fetchImpl?: typeof fetch }} options
 */
export function cloudflarePublisher({ zoneId, token, ttl = MIN_TTL, fetchImpl = (...args) => fetch(...args) }) {
  const url = `https://api.cloudflare.com/client/v4/zones/${zoneId}/dns_records`
  const seconds = Math.min(MAX_TTL, Math.max(MIN_TTL, Math.trunc(ttl) || MIN_TTL))
  const call = async (path, method = 'GET', body) => {
    let response, data
    try {
      response = await fetchImpl(url + path, {
        method,
        headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/json' } : {}) },
        body: body && JSON.stringify(body),
        redirect: 'manual',
        signal: AbortSignal.timeout(TIMEOUT_MS),
      })
      data = await response.json()
    } catch {
      throw new DnsError('dns_unavailable')
    }
    // The provider's message can name the zone or token: it is never passed on.
    if (!response.ok || data?.success !== true) throw new DnsError('dns_unavailable')
    return data
  }
  const entry = (name, value) => ({
    name,
    type: 'TXT',
    content: splitTxt(value),
    ttl: seconds,
    comment: OWNER,
  })
  return {
    ttl: seconds,
    /** Every record at the name that a BIP-353 wallet would look at. */
    async getRecord(name) {
      const { result, result_info: info } = await call(`?name=${encodeURIComponent(name)}&per_page=100`)
      if (!Array.isArray(result) || (info?.total_pages ?? 1) > 1) throw new DnsError('dns_unavailable')
      return result
        .filter((row) => row.name === name && ['TXT', 'CNAME'].includes(row.type))
        .map((row) => ({ id: row.id, type: row.type, value: joinTxt(row.content), ours: row.comment === OWNER }))
        .filter((row) => row.type === 'CNAME' || /^(?:bitcoin:|satspath-rail-disabled=)/i.test(row.value))
        .map(({ type, ...row }) => (type === 'CNAME' ? { ...row, ours: false } : row))
    },
    async createRecord(name, value) {
      return (await call('', 'POST', entry(name, value))).result.id
    },
    async updateRecord(id, name, value) {
      await call('/' + encodeURIComponent(id), 'PUT', entry(name, value))
    },
    async deleteRecord(id) {
      await call('/' + encodeURIComponent(id), 'DELETE')
    },
  }
}

/** For tests and the local preview. Nothing leaves the process. */
export function memoryPublisher({ ttl = MIN_TTL } = {}) {
  const rows = new Map()
  let serial = 0
  return {
    ttl,
    rows,
    getRecord: async (name) => [...rows.values()].filter((r) => r.name === name).map(({ name: _, ...r }) => r),
    async createRecord(name, value) {
      const id = String(++serial)
      rows.set(id, { id, name, value, ours: true })
      return id
    },
    updateRecord: async (id, name, value) => void rows.set(id, { id, name, value, ours: true }),
    deleteRecord: async (id) => void rows.delete(id),
  }
}

/**
 * Validates the whole DNSSEC chain locally, from the root keys to the TXT record, with the same SDK
 * the wallet uses. It asks two providers and requires them to agree.
 *
 * `loadSdk` returns the initialized `@satspath/wasm/signed-profile` module.
 */
export function dnssecVerifier(loadSdk) {
  return async (alias) => {
    let resolver
    try {
      const sdk = await loadSdk()
      resolver = new sdk.Bip353Resolver()
      const found = JSON.parse(await resolver.resolve_alias_async(alias))
      if (found.dnssec_validated !== true || found.name?.dns_name !== recordName(alias))
        return { ok: false, code: 'dnssec_invalid' }
      return { ok: true, uri: found.bitcoin_uri, ttl: found.ttl_seconds }
    } catch (error) {
      const code = error?.code
      if (code === 'DnssecBogus' || code === 'DnssecUnsigned') return { ok: false, code: 'dnssec_invalid' }
      return { ok: false, code: code === 'NoPaymentInstruction' ? 'missing' : 'unavailable' }
    } finally {
      resolver?.free()
    }
  }
}
