// BOLT12 offers for tests. They name the public key of the number 1, so nobody can use them to receive.
import { encodeBolt12 } from 'bolt12-utils'

const text = (value) => [...new TextEncoder().encode(value)]
const number = (value) => {
  let hex = value.toString(16)
  if (hex.length % 2) hex = '0' + hex
  return [...Buffer.from(hex, 'hex')]
}
const KEY = [...Buffer.from('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex')]

export function testOffer({ chain, amount, description, expiry, issuer } = {}) {
  const records = [
    [2, chain && [...Buffer.from(chain, 'hex')]],
    [8, amount && number(amount)],
    [10, description && text(description)],
    [14, expiry && number(expiry)],
    [18, issuer && text(issuer)],
    [22, KEY],
  ]
  const size = (n) => (n < 253 ? [n] : [253, n >> 8, n & 255])
  const bytes = records.flatMap(([type, data]) => (data ? [type, ...size(data.length), ...data] : []))
  return encodeBolt12('lno', Uint8Array.from(bytes))
}
