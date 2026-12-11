import test from 'node:test';
import assert from 'node:assert/strict';
import { parsePaymentRequest } from '../src/payment-request.mjs';

const link = 'http://127.0.0.1:9737/#satspath-request=1&recipient=chelo%40satspath.com&sats=1000&network=regtest';

test('a shared request identifies the exact recipient, amount and network', () => {
  assert.deepEqual(parsePaymentRequest(link), {
    recipient: 'chelo@satspath.com', amount_sats: 1000, network: 'regtest',
  });
  assert.equal(parsePaymentRequest(link.replace('chelo', 'truja')).recipient, 'truja@satspath.com');
});

test('malformed QR payloads and ambiguous request values are rejected', () => {
  for (const value of [
    'bitcoin:bcrt1qexample?amount=0.00001000',
    link.replace('1000', '1.1'),
    link.replace('1000', '0'),
    link.replace('regtest', 'other'),
    link + '&sats=2000',
    link.replace('&network=regtest', '&recipient=truja%40satspath.com'),
    link.replace('http:', 'javascript:'),
  ]) assert.throws(() => parsePaymentRequest(value));
});
