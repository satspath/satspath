// HTTPS GET for Node (local service and live checks), where private networks are reachable.
//
// The address check runs inside the connection's own DNS lookup, so the socket can only open to an
// address that was just validated. There is no second resolution for DNS rebinding to change.
// The Worker cannot pin addresses: there, use `checkPublic` from external.mjs instead.
import { lookup as systemLookup } from 'node:dns'
import { request } from 'node:https'
import { Readable } from 'node:stream'
import ipaddr from 'ipaddr.js'

export function isPublicIp(address) {
  try {
    const ip = ipaddr.parse(address)
    if (ip.range() !== 'unicast') return false
    // Global IPv6 unicast (2000::/3) only: excludes mapped and translated addresses.
    return ip.kind() === 'ipv4' || (ip.toByteArray()[0] & 0xe0) === 0x20
  } catch {
    return false
  }
}

/** A `lookup` for net.connect that fails unless every answer is public. */
export const publicLookup =
  (lookup = systemLookup) =>
  (host, options, callback) =>
    lookup(host, { ...options, all: true }, (error, addresses) => {
      if (error) return callback(error)
      if (!addresses.length || !addresses.every(({ address }) => isPublicIp(address)))
        return callback(new Error('address_not_public'))
      if (options.all) return callback(null, addresses)
      callback(null, addresses[0].address, addresses[0].family)
    })

/** Never follows redirects. `lookup` can be replaced in tests. */
export function pinnedFetch(url, { headers, signal, lookup } = {}) {
  return new Promise((resolve, reject) => {
    const target = new URL(url)
    // An IP literal would skip the lookup, and with it the address check.
    if (target.protocol !== 'https:' || ipaddr.isValid(target.hostname.replace(/^\[|\]$/g, '')))
      return reject(new Error('url_not_allowed'))
    const req = request(target, { headers, signal, agent: false, lookup: publicLookup(lookup) }, (res) => {
      // Node accepts answers that `Response` refuses, such as status 600. Thrown here, that would end the process.
      try {
        const out = new Headers()
        for (const [key, value] of Object.entries(res.headers)) if (typeof value === 'string') out.set(key, value)
        const empty = [204, 205, 304].includes(res.statusCode)
        const response = new Response(empty ? null : Readable.toWeb(res), { status: res.statusCode, headers: out })
        if (empty) res.resume()
        resolve(response)
      } catch (error) {
        reject(error)
        req.destroy()
      }
    })
    req.on('error', reject)
    req.end()
  })
}
