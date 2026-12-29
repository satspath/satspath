import assert from 'node:assert/strict'
import { get, request as httpRequest } from 'node:http'
import { test } from 'node:test'
import { createApp } from '../src/app.mjs'
import { ADDRESS, fakePasskey, OFFER, startApp } from './helpers.mjs'
import { testOffer } from './offer.mjs'

const KEY = 'invoice-key-invoice'
const RECORD = 'jorge.user._bitcoin-payment.cheritocafe.com'

/** A store with LNbits connected and one alias. */
async function shop(t, options) {
  const context = await startApp(t, options)
  const { session, id } = context.user('jorge@cheritocafe.com', 'admin')
  const as = (path, body) => context.call(path, { body, session })
  assert.equal((await as('/api/lnbits', { url: 'http://lnbits:5000', key: KEY })).status, 200)
  assert.equal((await as('/api/aliases', { name: 'Jorge' })).body.address, 'jorge@cheritocafe.com')
  return { ...context, session, id, as }
}
const destinations = (extra) => ({ lightning: { kind: 'store' }, onchain: '', offer: '', enabled: true, ...extra })
const records = (publisher) => [...publisher.rows.values()].map(({ name, value }) => [name, value])

test('a payer gets an LNbits invoice for the exact amount', async (t) => {
  const { call, lnbits } = await shop(t)
  const pay = (await call('/.well-known/lnurlp/jorge')).body
  assert.equal(pay.tag, 'payRequest')
  assert.equal(pay.callback, 'https://pay.cheritocafe.com/.well-known/lnurlp/jorge/callback')
  assert.deepEqual(JSON.parse(pay.metadata)[1], ['text/identifier', 'jorge@cheritocafe.com'])
  const paid = await call('/.well-known/lnurlp/jorge/callback?amount=21000&comment=caf%C3%A9')
  assert.match(paid.body.pr, /^lnbc210000p/)
  assert.equal(paid.headers.get('access-control-allow-origin'), '*')
  const { body } = lnbits.calls.at(-1)
  assert.equal(body.out, false)
  assert.equal(body.amount, 21)
  assert.equal(body.memo, 'jorge@cheritocafe.com: café')
  for (const query of ['', '?amount=1', '?amount=21500', `?amount=21000&comment=${'x'.repeat(141)}`])
    assert.equal((await call('/.well-known/lnurlp/jorge/callback' + query)).body.status, 'ERROR')
  assert.equal((await call('/.well-known/lnurlp/nadie')).body.status, 'ERROR')
})

test('secrets never reach the browser', async (t) => {
  const { as } = await shop(t)
  const seen = JSON.stringify([(await as('/api/me')).body, (await as('/api/aliases')).body])
  assert.ok(!seen.includes(KEY))
  assert.equal((await as('/api/lnbits', { url: 'http://lnbits:5000', key: 'admin-key-admin-key' })).body.error, 'lnbits_admin_key')
})

test('the DNS record follows the destinations', async (t) => {
  const { as, publisher } = await shop(t)
  const save = (extra) => as('/api/aliases/jorge', destinations(extra))
  assert.equal((await save({ onchain: ADDRESS })).body.dns.state, 'none')
  assert.deepEqual(records(publisher), [])
  await save({ onchain: ADDRESS, publishOnchain: true })
  assert.deepEqual(records(publisher), [[RECORD, `bitcoin:${ADDRESS}`]])
  assert.equal((await save({ onchain: ADDRESS, offer: OFFER })).body.dns.state, 'published')
  assert.deepEqual(records(publisher), [[RECORD, `bitcoin:${ADDRESS}?lno=${OFFER}`]])
  await save({ onchain: ADDRESS, offer: OFFER, enabled: false })
  assert.deepEqual(records(publisher), [])
  for (const [extra, code] of [
    [{ onchain: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx' }, 'invalid_address_btc'],
    [{ offer: 'lno1nope' }, 'invalid_offer'],
    [{ lightning: { kind: 'address', address: 'ana@cheritocafe.com' } }, 'own_domain'],
    [{ lightning: { kind: 'other' } }, 'invalid_lightning'],
  ])
    assert.equal((await save(extra)).body.error, code)
})

test('a record made by someone else is left alone', async (t) => {
  const { as, publisher } = await shop(t)
  publisher.rows.set('x', { id: 'x', name: RECORD, value: 'bitcoin:other', ours: false })
  assert.equal((await as('/api/aliases/jorge', destinations({ offer: OFFER }))).body.dns.state, 'busy')
  assert.deepEqual(records(publisher), [[RECORD, 'bitcoin:other']])
})

test('without a DNS account the owner gets the record to copy, and is told to remove it', async (t) => {
  const { as } = await shop(t, { publisher: null, verifyDns: async () => ({ ok: false, code: 'missing' }) })
  const saved = (await as('/api/aliases/jorge', destinations({ offer: OFFER }))).body.dns
  assert.deepEqual(saved, { state: 'manual', record: RECORD, value: `bitcoin:?lno=${OFFER}` })
  assert.equal((await as('/api/aliases/jorge', destinations())).body.dns.state, 'remove')
  await as('/api/aliases/jorge/check', {})
  assert.equal((await as('/api/aliases')).body.aliases[0].dns.state, 'none')
})

test('a failed DNS change is shown, retried and blocks deleting the alias', async (t) => {
  const { as, app, publisher } = await shop(t)
  const { getRecord } = publisher
  await as('/api/aliases/jorge', destinations({ offer: OFFER }))
  publisher.getRecord = async () => {
    throw new Error('down')
  }
  assert.equal((await as('/api/aliases/jorge', destinations())).body.dns.state, 'error')
  assert.equal((await as('/api/aliases/jorge/delete', {})).body.error, 'dns_unavailable')
  assert.equal(records(publisher).length, 1)
  publisher.getRecord = getRecord
  await app.dns.refresh()
  assert.deepEqual(records(publisher), [])
  assert.equal((await as('/api/aliases/jorge/delete', {})).status, 200)
  assert.deepEqual((await as('/api/aliases')).body.aliases, [])
})

test('a shared alias belongs to that person until the admin takes it back', async (t) => {
  const { as, call, user, store, publisher } = await shop(t)
  await as('/api/aliases', { name: 'ana' })
  const ana = user('ana@cheritocafe.com', 'member')
  store.saveAlias({ ...store.alias('ana'), owner_id: ana.id })
  const asAna = (path, body) => call(path, { body, session: ana.session })

  assert.deepEqual((await asAna('/api/aliases')).body.aliases.map((a) => a.name), ['ana'])
  assert.equal((await asAna('/api/aliases/jorge', destinations())).status, 404)
  for (const [path, body] of [['/api/aliases', { name: 'x' }], ['/api/lnbits', {}], ['/api/dns', {}], ['/api/aliases/ana/share', {}], ['/api/aliases/ana/delete', {}]])
    assert.equal((await asAna(path, body)).status, 403)
  assert.equal((await asAna('/api/me')).body.lnbitsUrl, undefined)

  assert.equal((await asAna('/api/aliases/ana', destinations({ offer: OFFER, onchain: ADDRESS }))).body.dns.state, 'published')
  assert.equal((await as('/api/aliases/ana', destinations())).body.error, 'shared_alias')
  assert.equal((await as('/api/aliases/ana/share', {})).body.error, 'shared_alias')

  const back = (await as('/api/aliases/ana/take-back', {})).body
  assert.deepEqual([back.shared, back.onchain, back.offer, back.lightning.kind], [false, null, null, 'store'])
  assert.deepEqual(records(publisher), [])
  assert.equal((await asAna('/api/aliases')).status, 401)
})

test('invitations work once, for one alias, and can be cancelled', async (t) => {
  const { as, call } = await shop(t)
  const share = async () => (await as('/api/aliases/jorge/share', {})).body.url.split('#claim=')[1]
  const first = await share()
  assert.equal((await call('/api/link', { body: { token: first } })).body.address, 'jorge@cheritocafe.com')
  const second = await share()
  assert.equal((await call('/api/link', { body: { token: first } })).status, 404)
  assert.equal((await call('/api/claim/start', { body: { token: second } })).status, 200)
  await as('/api/aliases/jorge/take-back', {})
  assert.equal((await call('/api/claim/start', { body: { token: second } })).status, 404)
})

test('changes need this site, a session and a recent passkey', async (t) => {
  const { call, session, store } = await shop(t)
  const body = destinations()
  assert.equal((await call('/api/aliases/jorge', { body })).status, 401)
  assert.equal((await call('/api/aliases/jorge', { body, session, origin: 'https://evil.com' })).status, 403)
  store.run('UPDATE sessions SET verified = 0')
  assert.equal((await call('/api/aliases/jorge', { body, session })).body.error, 'confirm')
  assert.equal((await call('/api/aliases', { session })).status, 200)
  store.run('UPDATE sessions SET expires = 0')
  assert.equal((await call('/api/aliases', { session })).status, 401)
})

test('the first link claims the instance, later ones only recover it', async (t) => {
  const { app, call, user } = await startApp(t)
  const token = app.setupLink().split('#claim=')[1]
  assert.deepEqual((await call('/api/link', { body: { token } })).body, { alias: null, address: null, recovery: false })
  assert.equal((await call('/api/claim/start', { body: { token, name: 'con espacio' } })).body.error, 'invalid_name')
  assert.equal((await call('/api/claim/start', { body: { token: 'x', name: 'jorge' } })).status, 404)
  const { body } = await call('/api/claim/start', { body: { token, name: 'jorge' } })
  assert.equal(body.options.authenticatorSelection.userVerification, 'required')
  assert.deepEqual(body.options.pubKeyCredParams.map(({ alg }) => alg), [-7, -257])
  assert.equal((await call('/api/claim/finish', { body: { flow: body.flow, response: {} } })).body.error, 'passkey_failed')
  assert.equal((await call('/api/claim/finish', { body: { flow: body.flow, response: {} } })).body.error, 'expired_challenge')
  user('jorge@cheritocafe.com', 'admin')
  assert.equal((await call('/api/link', { body: { token } })).body.recovery, true)
})

test('the payment page offers one code for both networks and sees the payment', async (t) => {
  const { as, call, lnbits } = await shop(t)
  await as('/api/aliases/jorge', destinations({ onchain: ADDRESS }))
  const info = (await call('/api/pay/jorge')).body
  assert.match(info.lightning.uri, /^lightning:LNURL1/)
  assert.equal(info.onchain.address, ADDRESS)
  const request = (sats) => call('/api/pay/jorge/request', { body: { sats } })
  const both = (await request(150_000_000)).body
  assert.equal(both.uri, `bitcoin:${ADDRESS}?amount=1.50000000`) // Over the Lightning limit.
  const pay = (await request(2100)).body
  assert.equal(pay.uri, `bitcoin:${ADDRESS}?amount=0.00002100&lightning=${pay.invoice}`)
  assert.equal((await request(100)).body.onchain, null)
  assert.equal((await request(0)).body.error, 'invalid_amount')
  assert.equal((await call(`/api/pay/jorge/status/${pay.hash}`)).body.paid, false)
  lnbits.paid.add(pay.hash)
  assert.equal((await call(`/api/pay/jorge/status/${pay.hash}`)).body.paid, true)
  assert.equal((await call(`/api/pay/jorge/status/${'0'.repeat(64)}`)).status, 404)
})

test('one visitor cannot flood the server', async (t) => {
  const { call } = await shop(t, { trustProxy: true })
  const from = (ip) => call('/.well-known/lnurlp/jorge', { headers: { 'x-forwarded-for': `9.9.9.9, ${ip}` } })
  for (let i = 0; i < 60; i++) await from('1.1.1.1')
  assert.equal((await from('1.1.1.1')).body.status, 'ERROR')
  assert.equal((await from('2.2.2.2')).body.tag, 'payRequest')
})

test('a local instance uses localhost, publishes nothing and is payable from the network', async (t) => {
  const context = await startApp(t, { publicUrl: 'http://localhost:8353', domain: 'localhost', local: true, lan: async () => '192.168.1.5' })
  const { session } = context.user('jorge@localhost', 'admin')
  const as = (path, body) => context.call(path, { body, session })
  await as('/api/lnbits', { url: 'http://localhost:5000', key: KEY })
  await as('/api/aliases', { name: 'jorge' })
  const saved = (await as('/api/aliases/jorge', destinations({ onchain: ADDRESS, offer: OFFER }))).body
  assert.equal(saved.address, 'jorge@localhost')
  assert.equal(saved.dns.state, 'none')
  assert.deepEqual(records(context.publisher), [])
  assert.equal((await as('/api/aliases')).body.aliases[0].payUrl, 'http://192.168.1.5:8353/pay/jorge')
  assert.equal((await as('/api/aliases/jorge/check', {})).body.web, 'local')
  assert.equal((await context.call('/api/pay/jorge')).body.lightning.qr, undefined)
  const pay = await context.call('/api/pay/jorge/request', { body: { sats: 2100 }, origin: 'http://192.168.1.5:8353' })
  assert.match(pay.body.uri, /&lightning=lnbc/)
  // The panel itself still only obeys its own address.
  assert.equal((await context.call('/api/aliases', { body: { name: 'x' }, session, origin: 'http://192.168.1.5:8353' })).status, 403)
})

test('publishing a local instance keeps the aliases and asks for a new passkey', async (t) => {
  const local = await startApp(t, { publicUrl: 'http://localhost:8353', domain: 'localhost', local: true })
  const { id } = local.user('jorge@localhost', 'admin')
  local.store.addAlias('jorge', id, { kind: 'none' }, 1)
  assert.equal(local.app.needsSetup(), false)
  const moved = createApp({ store: local.store, publicUrl: 'https://cheritocafe.com', domain: 'cheritocafe.com' })
  assert.equal(moved.needsSetup(), true)
})

test('a new local instance is claimed by opening it on its own computer', async (t) => {
  const { app, auth, user } = await startApp(t, { publicUrl: 'http://localhost:8353', domain: 'localhost', local: true })
  const me = (host) =>
    new Promise((resolve, reject) =>
      get({ port: app.server.address().port, path: '/api/me', headers: { host } }, async (res) => {
        let text = ''
        for await (const part of res) text += part
        resolve(JSON.parse(text).claim)
      }).on('error', reject),
    )
  const token = await me('localhost:8353')
  assert.equal(auth.link(token).alias, null)
  assert.equal(await me('localhost:8353'), token)
  assert.equal(await me('evil.com'), null)
  assert.equal(await me('192.168.1.5:8353'), null)
  // A restart prints another link and leaves this one working.
  const printed = app.setupLink().split('#claim=')[1]
  auth.link(token)
  auth.useLink(printed)
  assert.throws(() => auth.link(token))
  user('jorge@localhost', 'admin')
  assert.equal(await me('localhost:8353'), null)
})

const PANEL = 'https://pay.cheritocafe.com'
/** Runs `then` once, right after the server makes this query. */
const afterQuery = (store, sql, then) => {
  const { get: real } = store
  store.get = (query, ...args) => {
    const row = real(query, ...args)
    if (query === sql) {
      store.get = real
      then()
    }
    return row
  }
}

test('a passkey claims the instance, signs in and gets company', async (t) => {
  const { app, call, store } = await startApp(t)
  const key = fakePasskey(PANEL)
  const claim = { token: app.setupLink().split('#claim=')[1], name: 'jorge' }
  const made = (await call('/api/claim/start', { body: claim })).body
  assert.equal((await call('/api/claim/finish', { body: { flow: made.flow, response: key.create(made.options) } })).status, 200)
  assert.ok(store.alias('jorge'))
  const login = (await call('/api/login/start', { body: {} })).body
  const entered = await call('/api/login/finish', { body: { flow: login.flow, response: key.get(login.options) } })
  const session = /satspath_session=([^;]+)/.exec(entered.headers.get('set-cookie'))[1]
  const second = fakePasskey(PANEL)
  const more = (await call('/api/passkeys/start', { body: {}, session })).body
  assert.equal((await call('/api/passkeys/finish', { session, body: { flow: more.flow, response: second.create(more.options) } })).status, 200)
  assert.equal(store.all('SELECT id FROM credentials').length, 2)
})

test('recovery stops what the old passkeys had started', async (t) => {
  const { as, call, session, id, store, auth, app } = await shop(t)
  const key = fakePasskey(PANEL)
  const recover = () => {
    store.run('DELETE FROM credentials')
    store.run('DELETE FROM sessions')
  }
  // Adding a passkey while its answer is being checked.
  const add = (await as('/api/passkeys/start', {})).body
  afterQuery(store, 'SELECT 1 FROM credentials WHERE id = ?', recover)
  assert.equal((await as('/api/passkeys/finish', { flow: add.flow, response: key.create(add.options) })).body.error, 'login')
  assert.deepEqual(store.all('SELECT id FROM credentials'), [])

  // Signing in with a passkey that disappears meanwhile.
  const again = auth.startSession(id)
  const other = (await call('/api/passkeys/start', { body: {}, session: again })).body
  assert.equal((await call('/api/passkeys/finish', { session: again, body: { flow: other.flow, response: key.create(other.options) } })).status, 200)
  const login = (await call('/api/login/start', { body: {} })).body
  afterQuery(store, 'SELECT * FROM credentials WHERE id = ?', recover)
  assert.equal((await call('/api/login/finish', { body: { flow: login.flow, response: key.get(login.options) } })).body.error, 'unknown_passkey')
  assert.deepEqual(store.all('SELECT hash FROM sessions'), [])

  // Sending the change slowly.
  const slow = auth.startSession(id)
  const status = await new Promise((resolve, reject) => {
    const headers = { origin: PANEL, 'content-type': 'application/json', cookie: `satspath_session=${slow}` }
    const req = httpRequest({ port: app.server.address().port, path: '/api/aliases', method: 'POST', headers }, (res) => {
      res.resume()
      resolve(res.statusCode)
    }).on('error', reject)
    afterQuery(store, SESSION_QUERY, () => {
      recover()
      req.end('"tarde"}')
    })
    req.write('{"name":')
  })
  assert.equal(status, 401)
  assert.equal(store.alias('tarde'), undefined)
  assert.ok(session)
})
const SESSION_QUERY = `SELECT s.hash, s.verified, u.id, u.name, u.role FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.hash = ? AND s.expires > ?`

test('an offer too long for the DNS changes nothing', async (t) => {
  const { as, store } = await shop(t)
  const offer = testOffer({ description: 'x'.repeat(1500) })
  for (const enabled of [true, false]) {
    const saved = await as('/api/aliases/jorge', destinations({ offer, enabled }))
    assert.deepEqual([saved.status, saved.body.error], [400, 'uri_too_long'])
  }
  assert.equal(store.alias('jorge').offer, null)
  assert.equal(store.alias('jorge').enabled, true)
})

test('deleting an alias withdraws our record even next to a foreign one', async (t) => {
  const { as, publisher } = await shop(t)
  await as('/api/aliases/jorge', destinations({ offer: OFFER }))
  publisher.rows.set('x', { id: 'x', name: RECORD, value: 'bitcoin:other', ours: false })
  assert.deepEqual((await as('/api/aliases/jorge/delete', {})).body, { record: RECORD })
  assert.deepEqual(records(publisher), [[RECORD, 'bitcoin:other']])
})

test('a record published before disconnecting the DNS is not forgotten', async (t) => {
  const { as, store } = await shop(t, { publisher: null })
  await as('/api/aliases/jorge', destinations({ offer: OFFER }))
  store.saveDns('jorge', { ...store.alias('jorge').dns, state: 'published' })
  assert.equal((await as('/api/aliases/jorge', destinations({ offer: OFFER, enabled: false }))).body.dns.state, 'remove')
  assert.deepEqual((await as('/api/aliases/jorge/delete', {})).body, { record: RECORD })
})

test('an alias with only a BOLT12 offer can be paid from its page', async (t) => {
  const { as, call } = await shop(t)
  await as('/api/aliases/jorge', destinations({ lightning: { kind: 'none' }, offer: OFFER }))
  const info = (await call('/api/pay/jorge')).body
  assert.deepEqual([info.lightning, info.onchain], [null, null])
  assert.deepEqual([info.bolt12.offer, info.bolt12.uri], [OFFER, `bitcoin:?lno=${OFFER}`])
  const request = async (sats) => (await call('/api/pay/jorge/request', { body: { sats } })).body
  const pay = await request(2100)
  assert.equal(pay.uri, `bitcoin:?amount=0.00002100&lno=${OFFER}`)
  assert.deepEqual([pay.offer, pay.invoice, pay.hash], [OFFER, null, null])
  await as('/api/aliases/jorge', destinations({ lightning: { kind: 'none' }, offer: OFFER, onchain: ADDRESS }))
  assert.equal((await request(2100)).uri, `bitcoin:${ADDRESS}?amount=0.00002100&lno=${OFFER}`)
  // With an invoice, the code stays as it was.
  await as('/api/aliases/jorge', destinations({ offer: OFFER }))
  assert.match((await request(2100)).uri, /^lightning:lnbc/)
})
