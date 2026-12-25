import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { once } from 'node:events'
import { bech32 } from '@scure/base'
import { createApp } from '../src/app.mjs'
import { createAuth } from '../src/auth.mjs'
import { memoryPublisher } from '../src/bip353-dns.mjs'
import { openStore } from '../src/store.mjs'
import { testOffer } from './offer.mjs'

export const DOMAIN = 'cheritocafe.com'
export const ADDRESS = 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu'
export const OFFER = testOffer()

/** A BOLT11 invoice with a blank signature, enough for the checks made here. It cannot be paid. */
export function invoiceFor(msat, metadata, network = 'bc') {
  const number = (value, size) => Array.from({ length: size }, (_, i) => Math.floor(value / 32 ** (size - 1 - i)) % 32)
  const field = (type, bytes) => {
    const words = bech32.toWords(bytes)
    return [type, ...number(words.length, 2), ...words]
  }
  return bech32.encode(
    `ln${network}${msat * 10}p`,
    [
      ...number(Math.floor(Date.now() / 1000), 7),
      ...field(1, randomBytes(32)),
      ...field(23, createHash('sha256').update(metadata).digest()),
      ...field(16, randomBytes(32)),
      ...new Array(104).fill(0),
    ],
    false,
  )
}

/** A passkey in memory that signs like a real device, for one site. */
export function fakePasskey(origin) {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const { x, y } = publicKey.export({ format: 'jwk' })
  const id = randomBytes(16)
  const sha256 = (data) => createHash('sha256').update(data).digest()
  const base = (flags) => Buffer.concat([sha256(new URL(origin).hostname), Buffer.from([flags, 0, 0, 0, 0])])
  const client = (type, challenge) => Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }))
  const answer = (response) => ({
    id: id.toString('base64url'),
    rawId: id.toString('base64url'),
    type: 'public-key',
    clientExtensionResults: {},
    response: Object.fromEntries(Object.entries(response).map(([key, value]) => [key, value.toString('base64url')])),
  })
  return {
    create({ challenge }) {
      const key = Buffer.concat([
        Buffer.from('a5010203262001215820', 'hex'),
        Buffer.from(x, 'base64url'),
        Buffer.from('225820', 'hex'),
        Buffer.from(y, 'base64url'),
      ])
      const data = Buffer.concat([base(0x45), Buffer.alloc(16), Buffer.from([0, id.length]), id, key])
      const attestationObject = Buffer.concat([
        Buffer.from('a3', 'hex'),
        Buffer.from('\x63fmt\x64none\x67attStmt', 'latin1'),
        Buffer.from('a0', 'hex'),
        Buffer.from('\x68authData', 'latin1'),
        Buffer.from([0x58, data.length]),
        data,
      ])
      return answer({ clientDataJSON: client('webauthn.create', challenge), attestationObject })
    },
    get({ challenge }) {
      const authenticatorData = base(0x05)
      const clientDataJSON = client('webauthn.get', challenge)
      const signature = sign('sha256', Buffer.concat([authenticatorData, sha256(clientDataJSON)]), privateKey)
      return answer({ clientDataJSON, authenticatorData, signature })
    },
  }
}

/** An LNbits that only knows the calls used here. */
export function fakeLnbits() {
  const paid = new Set()
  const calls = []
  return {
    paid,
    calls,
    fetch: async (url, { headers, body }) => {
      calls.push({ url, body: body && JSON.parse(body) })
      if (headers['x-api-key'] === 'admin-key-admin-key') return Response.json({ name: 'Café', id: 'w1' })
      if (headers['x-api-key'] !== 'invoice-key-invoice') return Response.json({ detail: 'x' }, { status: 401 })
      const path = new URL(url).pathname
      if (path === '/api/v1/wallet') return Response.json({ name: 'Café', balance: 0 })
      if (path === '/api/v1/payments') {
        const { amount, unhashed_description: text } = JSON.parse(body)
        return Response.json({ bolt11: invoiceFor(amount * 1000, Buffer.from(text, 'hex').toString()) }, { status: 201 })
      }
      return Response.json({ paid: paid.has(path.split('/').at(-1)) })
    },
  }
}

export async function startApp(t, options = {}) {
  const store = openStore(':memory:')
  const publicUrl = options.publicUrl ?? 'https://pay.cheritocafe.com'
  const publisher = 'publisher' in options ? options.publisher : memoryPublisher()
  const lnbits = fakeLnbits()
  const app = createApp({ store, publicUrl, domain: DOMAIN, fetchImpl: lnbits.fetch, ...options, publisher })
  app.server.listen(0, '127.0.0.1')
  await once(app.server, 'listening')
  t.after(() => {
    app.server.close()
    app.server.closeAllConnections()
    store.close()
  })
  const auth = createAuth({ store, origin: publicUrl, rpId: new URL(publicUrl).hostname })
  const base = `http://127.0.0.1:${app.server.address().port}`
  const call = async (path, { body, session, origin = publicUrl, headers = {} } = {}) => {
    const response = await fetch(base + path, {
      method: body ? 'POST' : 'GET',
      headers: {
        ...(body && { 'content-type': 'application/json', origin }),
        ...(session && { cookie: `satspath_session=${session}` }),
        ...headers,
      },
      body: body && JSON.stringify(body),
    })
    return { status: response.status, body: await response.json(), headers: response.headers }
  }
  const user = (name, role) => {
    const id = auth.addUser(name, role)
    return { id, session: auth.startSession(id) }
  }
  return { app, store, publisher, lnbits, call, user, auth }
}
