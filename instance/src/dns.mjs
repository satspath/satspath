// Keeps the BIP-353 record of each alias in line with its settings.
import { cloudflarePublisher, DnsError, recordName } from './bip353-dns.mjs'
import { dnsPaymentUri } from './bip321.mjs'
import { fail, readJson } from './http.mjs'
import { readOffer } from './offer.mjs'

/** Finds the Cloudflare zone that holds `domain`, starting from the most specific name. */
export async function findZone(domain, token, fetchImpl = fetch) {
  const labels = domain.split('.')
  for (let i = 0; i < labels.length - 1; i++) {
    const name = labels.slice(i).join('.')
    let data
    try {
      const response = await fetchImpl(`https://api.cloudflare.com/client/v4/zones?name=${name}`, {
        headers: { authorization: `Bearer ${token}` },
        redirect: 'manual',
        signal: AbortSignal.timeout(10_000),
      })
      if ([400, 401, 403].includes(response.status)) fail('dns_token')
      data = await readJson(response)
    } catch (error) {
      throw error.code === 'dns_token' ? error : new DnsError('dns_unavailable')
    }
    if (data?.success && data.result?.[0]?.name === name) return { zoneId: data.result[0].id, zone: name }
  }
  return fail('dns_zone')
}

export const liveOffer = (offer) => {
  if (!offer) return undefined
  try {
    return readOffer(offer).offer
  } catch {
    return undefined // Expired since it was saved.
  }
}

/**
 * What the record should say. Phoenix reads it first and stops if it has no BOLT12 offer, without
 * trying Lightning Address. So an address alone is published only when there is no Lightning to break,
 * or when the owner asks for it.
 */
export function desiredRecord(alias) {
  const bolt12 = liveOffer(alias.offer)
  const lightning = alias.lightning.kind !== 'none'
  const onchain = (alias.onchain && (bolt12 || !lightning || alias.publish_onchain) && alias.onchain) || undefined
  if (!alias.enabled || (!bolt12 && !onchain)) return null
  return dnsPaymentUri({ onchain, bolt12 })
}

export function createDns({ store, domain, local = false, publisher, now = Date.now }) {
  // `localhost` has no public DNS.
  const desired = (alias) => (local ? null : desiredRecord(alias))
  const current = () => {
    const saved = store.setting('cloudflare')
    return publisher ?? (saved ? cloudflarePublisher(saved) : null)
  }
  let queue = Promise.resolve()

  const apply = async (name, value) => {
    const dns = current()
    const record = recordName(`${name}@${domain}`)
    // Without a DNS account the owner copies the record by hand.
    if (!dns) return { state: value ? 'manual' : 'none', record, value }
    try {
      const rows = await dns.getRecord(record)
      const ours = rows.filter((row) => row.ours)
      // Withdrawing ours is always right, even next to a record made by someone else.
      if (!value) for (const row of ours) await dns.deleteRecord(row.id)
      if (ours.length < rows.length || (value && rows.length > 1)) return { state: 'busy', record, value }
      const [row] = rows
      if (row && value && row.value !== value) await dns.updateRecord(row.id, record, value)
      else if (!row && value) await dns.createRecord(record, value)
      return { state: value ? 'published' : 'none', record, value, at: now() }
    } catch {
      return { state: 'error', record, value }
    }
  }

  /** One change at a time, always from the latest settings. */
  const sync = (name) => {
    const job = queue.then(async () => {
      const alias = store.alias(name)
      if (!alias) return null
      let result = await apply(name, desired(alias))
      // Without a DNS account nobody deletes the earlier record, whether we or the owner made it.
      if (result.state === 'none' && !current() && alias.dns.state !== 'none')
        result = { ...result, state: 'remove' }
      store.saveDns(name, result)
      return result
    })
    queue = job.catch(() => {})
    return job
  }

  return {
    sync,
    connected: () => Boolean(current()),
    /** Retries failures and withdraws offers that expired. */
    async refresh() {
      for (const alias of store.aliases())
        if (alias.dns.state === 'error' || (alias.dns.value ?? null) !== desired(alias)) await sync(alias.name)
    },
  }
}
