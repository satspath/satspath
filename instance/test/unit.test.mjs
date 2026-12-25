import assert from 'node:assert/strict'
import { once } from 'node:events'
import http from 'node:http'
import https from 'node:https'
import { syncBuiltinESMExports } from 'node:module'
import { test } from 'node:test'
import { desiredRecord, findZone } from '../src/dns.mjs'
import { checkInvoice, createAddresses, createLnbits, lnbitsUrl, parseAddress, parseMsat, storePayment } from '../src/lightning.mjs'
import { lanAddress } from '../src/lan.mjs'
import { pinnedFetch } from '../src/pinned-fetch.mjs'
import { ADDRESS, invoiceFor, OFFER } from './helpers.mjs'

const alias = (extra) => ({ enabled: true, lightning: { kind: 'store' }, onchain: null, offer: null, publish_onchain: false, ...extra })
const code = (expected) => (error) => error.code === expected

test('the record never breaks Phoenix unless the owner asks for it', () => {
  assert.equal(desiredRecord(alias()), null)
  assert.equal(desiredRecord(alias({ onchain: ADDRESS })), null)
  assert.equal(desiredRecord(alias({ onchain: ADDRESS, publish_onchain: true })), `bitcoin:${ADDRESS}`)
  assert.equal(desiredRecord(alias({ onchain: ADDRESS, lightning: { kind: 'none' } })), `bitcoin:${ADDRESS}`)
  assert.equal(desiredRecord(alias({ onchain: ADDRESS, offer: OFFER })), `bitcoin:${ADDRESS}?lno=${OFFER}`)
  assert.equal(desiredRecord(alias({ offer: OFFER })), `bitcoin:?lno=${OFFER}`)
  assert.equal(desiredRecord(alias({ onchain: ADDRESS, offer: OFFER, enabled: false })), null)
})

test('the LNbits key is never sent in clear over the internet', () => {
  for (const url of ['http://localhost:5000', 'http://192.168.1.5:5000/', 'http://lnbits:5000', 'https://demo.lnbits.com/wallet'])
    assert.equal(lnbitsUrl(url), new URL(url).origin)
  for (const url of ['http://demo.lnbits.com', 'http://8.8.8.8']) assert.throws(() => lnbitsUrl(url), code('lnbits_https'))
  for (const url of ['ftp://x', 'nope', 'https://user:pass@x.com']) assert.throws(() => lnbitsUrl(url), code('lnbits_url'))
})

test('the LNbits admin key is refused', async () => {
  const lnbits = (body, status) => createLnbits(async () => Response.json(body, { status }))
  assert.equal(await lnbits({ name: 'Café', balance: 0 }).check({ url: 'https://x.com', key: 'k' }), 'Café')
  await assert.rejects(lnbits({ name: 'Café', id: 'abc' }).check({}), code('lnbits_admin_key'))
  await assert.rejects(lnbits({ detail: 'no' }, 401).check({}), code('lnbits_key'))
  await assert.rejects(lnbits({ detail: 'no' }, 500).check({}), code('lnbits_unavailable'))
})

test('an invoice must match the amount and the description', () => {
  const { metadata } = storePayment('jorge@cheritocafe.com', 'https://x')
  const invoice = invoiceFor(21_000, metadata)
  assert.equal(checkInvoice(invoice, 21_000, metadata).invoice, invoice)
  assert.throws(() => checkInvoice(invoice, 22_000, metadata), code('invalid_invoice'))
  assert.throws(() => checkInvoice(invoice, 21_000, metadata + ' '), code('invalid_invoice'))
  assert.throws(() => checkInvoice(invoiceFor(21_000, metadata, 'tb'), 21_000, metadata), code('invalid_invoice'))
  assert.throws(() => checkInvoice('', 21_000, metadata), code('invalid_invoice'))
  const inTwoHours = Date.now() + 2 * 60 * 60_000
  assert.throws(() => checkInvoice(invoice, 21_000, metadata, inTwoHours), code('invalid_invoice'))
})

test('amounts are whole sats within the limits', () => {
  assert.equal(parseMsat('1000'), 1000)
  for (const value of [null, '', '0', '999', '1500', '-1000', '1e6', '1000000001000']) assert.throws(() => parseMsat(value), code('invalid_amount'))
})

test('a Lightning Address cannot loop back to this domain', () => {
  assert.equal(parseAddress(' Jorge@Blink.sv ', 'cheritocafe.com'), 'jorge@blink.sv')
  for (const value of ['ana@cheritocafe.com', 'ana@pay.cheritocafe.com']) assert.throws(() => parseAddress(value, 'cheritocafe.com'), code('own_domain'))
  for (const value of ['ana', 'ana@localhost', 'ana@1.2.3.4', 'a/b@x.com', 'ana@x.com:80']) assert.throws(() => parseAddress(value, 'cheritocafe.com'), code('invalid_address_ln'))
})

test('a Lightning Address answer is passed on unchanged and its invoice is checked', async () => {
  const metadata = '[["text/plain", "Pago a jorge"],  ["text/identifier","jorge@blink.sv"]]'
  const pay = { tag: 'payRequest', callback: 'https://blink.sv/cb?x=1', minSendable: 1000, maxSendable: 1e8, metadata, extra: 1 }
  const addresses = createAddresses(async (url) => Response.json(url.includes('/cb') ? { pr: invoiceFor(Number(new URL(url).searchParams.get('amount')), metadata) } : pay))
  assert.deepEqual(await addresses.resolve('jorge@blink.sv'), pay)
  assert.match((await addresses.invoice('jorge@blink.sv', 5000)).invoice, /^lnbc/)
  await assert.rejects(addresses.invoice('jorge@blink.sv', 2e8), code('invalid_amount'))
  const cheat = createAddresses(async (url) => Response.json(url.includes('/cb') ? { pr: invoiceFor(9000, metadata) } : pay))
  await assert.rejects(cheat.invoice('jorge@blink.sv', 5000), code('invalid_invoice'))
  const plain = createAddresses(async () => Response.json({ ...pay, callback: 'http://blink.sv/cb' }))
  await assert.rejects(plain.resolve('jorge@blink.sv'), code('address_unavailable'))
})

test('finds the zone of a subdomain and reports a bad token', async () => {
  const zones = async (url) => Response.json({ success: true, result: url.endsWith('=cheritocafe.com') ? [{ id: 'z', name: 'cheritocafe.com' }] : [] })
  assert.deepEqual(await findZone('pay.cheritocafe.com', 't', zones), { zoneId: 'z', zone: 'cheritocafe.com' })
  await assert.rejects(findZone('otro.com', 't', zones), code('dns_zone'))
  await assert.rejects(findZone('otro.com', 't', async () => Response.json({}, { status: 403 })), code('dns_token'))
})

test('a provider with an impossible status cannot end the process', async (t) => {
  const server = http.createServer((req, res) => res.writeHead(Number(req.url.slice(1))).end('{}')).listen(0, '127.0.0.1')
  await once(server, 'listening')
  // The address check needs a public server, so only the connection is replaced.
  const { request } = https
  https.request = (url, options, done) => http.request({ port: server.address().port, path: url.pathname, agent: false }, done)
  syncBuiltinESMExports()
  t.after(() => {
    https.request = request
    syncBuiltinESMExports()
    server.close()
  })
  await assert.rejects(pinnedFetch('https://blink.sv/600'), RangeError)
  assert.equal(await (await pinnedFetch('https://blink.sv/200')).text(), '{}')
  assert.equal((await pinnedFetch('https://blink.sv/204')).status, 204)
})

test('the network address is found without internet', async () => {
  const entry = (address, internal = false) => ({ address, internal, family: 'IPv4' })
  const interfaces = () => ({
    lo: [entry('127.0.0.1', true)],
    link: [entry('169.254.3.4')],
    docker: [entry('172.17.0.1')],
    wifi: [{ address: 'fe80::1', internal: false, family: 'IPv6' }, entry('192.168.0.12')],
  })
  assert.equal(await lanAddress({ route: async () => null, interfaces }), '192.168.0.12')
  assert.equal(await lanAddress({ route: async () => '10.0.0.4', interfaces }), '10.0.0.4')
  assert.equal(await lanAddress({ route: async () => null, interfaces: () => ({ lo: [entry('127.0.0.1', true)] }) }), null)
})
