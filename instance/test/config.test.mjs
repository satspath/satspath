import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readConfig } from '../src/config.mjs'

const pick = (env) => {
  const { domain, publicUrl, local, host } = readConfig(env)
  return [domain, publicUrl, local, host]
}

test('the aliases take the name of the place that hosts them', () => {
  assert.deepEqual(pick({}), ['localhost', 'http://localhost:8353', true, '0.0.0.0'])
  assert.deepEqual(pick({ PORT: '9000' }), ['localhost', 'http://localhost:9000', true, '0.0.0.0'])
  assert.deepEqual(pick({ DOMAIN: 'cheritocafe.com' }), ['cheritocafe.com', 'https://cheritocafe.com', false, '127.0.0.1'])
  assert.deepEqual(pick({ PUBLIC_URL: 'https://pay.cheritocafe.com' }), ['pay.cheritocafe.com', 'https://pay.cheritocafe.com', false, '127.0.0.1'])
  assert.deepEqual(pick({ DOMAIN: 'cheritocafe.com', PUBLIC_URL: 'https://pay.cheritocafe.com' }).slice(0, 2), ['cheritocafe.com', 'https://pay.cheritocafe.com'])
})
