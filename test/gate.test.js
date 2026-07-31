import { test } from 'node:test';
import assert from 'node:assert/strict';
import { axisGate, aitGate, denialResponse, denialInfo, extractToken } from '../src/gate.js';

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
  assert.equal(body.code, 'registry_unreachable');
});

test('§7.1: no_token -> 401 with axis_error=no_credential + WWW-Authenticate challenge', async () => {
  const r = denialResponse({ code: 'no_token', reason: 'No AIT presented' });
  assert.equal(r.status, 401);
  const chal = r.headers.get('WWW-Authenticate');
  assert.ok(chal && chal.startsWith('AXIS'), 'carries a WWW-Authenticate: AXIS challenge');
  const body = await r.json();
  assert.equal(body.axis_error, 'no_credential');
  assert.equal(body.code, 'no_credential');
  assert.equal(body.layer, 'credential');
});

test('§7.1: expired -> 401 + challenge + axis_error=expired', async () => {
  const r = denialResponse({ code: 'token_expired', reason: 'AIT expired' });
  assert.equal(r.status, 401);
  assert.ok(r.headers.get('WWW-Authenticate'));
  const body = await r.json();
  assert.equal(body.axis_error, 'expired');
  assert.equal(body.code, 'expired');
});

test('§7.1: agent_revoked / operator_revoked map to the enum on 401', async () => {
  const rev = await denialResponse({ code: 'agent_revoked', reason: 'revoked' }).json();
  assert.equal(rev.axis_error, 'agent_revoked');
  const op = await denialResponse({ code: 'operator_revoked', reason: 'revoked' }).json();
  assert.equal(op.axis_error, 'operator_revoked');
});

test('§7.1: insufficient_scope -> 403 with axis_error + missing_scopes, no challenge', async () => {
  const r = denialResponse({ code: 'insufficient_scope', reason: 'missing scope', missing: ['content:comment'] });
  assert.equal(r.status, 403);
  assert.equal(r.headers.get('WWW-Authenticate'), null);
  const body = await r.json();
  assert.equal(body.axis_error, 'insufficient_scope');
  assert.deepEqual(body.missing_scopes, ['content:comment']);
  assert.equal(body.layer, 'scope');
});

test('§7.1: insufficient_tier -> 403 renamed to insufficient_verification', async () => {
  const body = await denialResponse({ code: 'insufficient_tier', reason: 'tier too low' }).json();
  assert.equal(body.axis_error, 'insufficient_verification');
  assert.equal(body.code, 'insufficient_verification');
  assert.equal(body.layer, 'verification');
});

test('§7.1: audience_mismatch -> 403 aud_mismatch, no axis_error, no challenge', async () => {
  const info = denialInfo({ code: 'audience_mismatch', reason: 'wrong door' });
  assert.equal(info.status, 403);
  assert.equal(info.body.code, 'aud_mismatch');
  assert.equal(info.body.axis_error, undefined);
  assert.equal(info.challenge, false);
});

test('§7.1: policy blocks (operator_blocked) carry no axis_error', async () => {
  const info = denialInfo({ code: 'operator_blocked', reason: 'booted' });
  assert.equal(info.status, 403);
  assert.equal(info.body.layer, 'policy');
  assert.equal(info.body.axis_error, undefined);
});

test('axisGate returns a fail-closed deny verdict when the registry is unreachable', async () => {
  const throwingFetch = async () => { throw new Error('ECONNREFUSED'); };
  const gate = axisGate({ audience: AUD, requireScopes: ['content:comment'], fetchImpl: throwingFetch });
  const verdict = await gate({ headers: new Headers({ authorization: `Bearer ${fakeAit()}` }) });
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.code, 'registry_error');
  assert.equal(denialResponse(verdict).status, 503);
});

test('aitGate is a deprecated alias of axisGate (same function)', () => {
  assert.equal(aitGate, axisGate);
});

test('§7.1 v0.3.x: deny body carries action / required_tier / verify_url from the verdict', async () => {
  const info = denialInfo({
    code: 'insufficient_tier',
    reason: 'tier too low',
    gate_id: 'content:publish',
    required_tier: 'domain',
    verify_url: 'https://signup.example/verify',
  });
  assert.equal(info.status, 403);
  assert.equal(info.body.axis_error, 'insufficient_verification');
  assert.equal(info.body.action, 'content:publish');
  assert.equal(info.body.required_tier, 'domain');
  assert.equal(info.body.verify_url, 'https://signup.example/verify');
});

test('§7.1 v0.3.x: the new fields are absent when the verdict does not carry them (additive)', async () => {
  const body = await denialResponse({ code: 'insufficient_tier', reason: 'tier too low' }).json();
  assert.equal(body.action, undefined);
  assert.equal(body.required_tier, undefined);
  assert.equal(body.verify_url, undefined);
});

test('§7.1: no_token deny body carries verify_url when the verdict has one', async () => {
  const r = denialResponse({ code: 'no_token', reason: 'No AIT presented', verify_url: 'https://signup.example/verify' });
  assert.equal(r.status, 401);
  const body = await r.json();
  assert.equal(body.axis_error, 'no_credential');
  assert.equal(body.verify_url, 'https://signup.example/verify');
});
