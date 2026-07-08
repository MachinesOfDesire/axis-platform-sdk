import { test } from 'node:test';
import assert from 'node:assert/strict';
import { aitGate, denialResponse, extractToken } from '../src/gate.js';

const AUD = 'comments.example.com';

function b64url(obj) {
  return Buffer.from(JSON.stringify(obj)).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function fakeAit({ aud = AUD } = {}) {
  return `${b64url({ typ: 'AIT', alg: 'EdDSA' })}.${b64url({ aud, iss: 'axis:op:agent', exp: Math.floor(Date.now() / 1000) + 3600 })}.sig`;
}

test('extractToken: Bearer, X-AXIS-Token, ?ait= on a Fetch Request', () => {
  assert.equal(extractToken({ headers: new Headers({ authorization: 'Bearer abc' }) }), 'abc');
  assert.equal(extractToken({ headers: new Headers({ 'x-axis-token': 'xyz' }) }), 'xyz');
  assert.equal(extractToken({ headers: new Headers(), url: 'https://x.example/p?ait=qqq' }), 'qqq');
  assert.equal(extractToken({ headers: new Headers() }), null);
});

test('denialResponse maps codes to stable HTTP statuses', async () => {
  const r401 = denialResponse({ code: 'no_token', reason: 'no token' });
  assert.equal(r401.status, 401);
  const r403 = denialResponse({ code: 'insufficient_scope', reason: 'missing scope' });
  assert.equal(r403.status, 403);
  // Registry unreachable is a retryable server condition, not a client rejection.
  const r503 = denialResponse({ code: 'registry_error', reason: 'Registry unreachable' });
  assert.equal(r503.status, 503);
  const body = await r503.json();
  assert.equal(body.error, 'registry_error');
});

test('aitGate returns a fail-closed deny verdict when the registry is unreachable', async () => {
  const throwingFetch = async () => { throw new Error('ECONNREFUSED'); };
  const gate = aitGate({ audience: AUD, requireScopes: ['content:comment'], fetchImpl: throwingFetch });
  const verdict = await gate({ headers: new Headers({ authorization: `Bearer ${fakeAit()}` }) });
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.code, 'registry_error');
  assert.equal(denialResponse(verdict).status, 503);
});
