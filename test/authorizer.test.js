import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SwitchAuthorizer } from '../src/authorizer.js';

const AUD = 'comments.example.com';

function b64url(obj) {
  return Buffer.from(JSON.stringify(obj)).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function fakeAit({ aud = AUD } = {}) {
  return `${b64url({ typ: 'AIT', alg: 'EdDSA' })}.${b64url({ aud, iss: 'axis:op:agent', exp: Math.floor(Date.now() / 1000) + 3600 })}.sig`;
}
function stub(routes) {
  return async (url) => {
    for (const [m, body] of routes) {
      if (String(url).includes(m)) {
        const status = body.__status || 200;
        return { status, ok: status >= 200 && status < 300, text: async () => JSON.stringify(body), json: async () => body };
      }
    }
    return { status: 404, ok: false, text: async () => '{}', json: async () => ({}) };
  };
}

const okVerify = ['/verify', { valid: true, agent_id: 'axis:op:agent', operator_id: 'axis:op:operator', delegation_valid: true, effective_scope: ['comments:write'] }];

test('disabled gate => gate_closed (no registry call)', async () => {
  let called = false;
  const auth = new SwitchAuthorizer({ audience: AUD, gates: { 'comments:write': { enabled: false } } });
  const v = await auth.authorize(fakeAit(), 'comments:write', { fetchImpl: async () => { called = true; return {}; } });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'gate_closed');
  assert.equal(called, false);
});

test('unknown gate, closed posture => gate_unknown', async () => {
  const auth = new SwitchAuthorizer({ audience: AUD, defaultAllow: false, gates: {} });
  const v = await auth.authorize(fakeAit(), 'nope:nope', {});
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'gate_unknown');
});

test('enabled gate + valid AIT + sufficient scope => accepted', async () => {
  const auth = new SwitchAuthorizer({ audience: AUD, gates: { 'comments:write': { enabled: true, requireScopes: ['comments:write'] } } });
  const v = await auth.authorize(fakeAit(), 'comments:write', { fetchImpl: stub([okVerify]) });
  assert.equal(v.accepted, true);
  assert.equal(v.agent_id, 'axis:op:agent');
});

test('gate minTier propagates to a tier denial', async () => {
  // 'kyb_business' is deliberately the legacy alias here — keeps alias-based
  // gate configs covered until the aliases are removed.
  const auth = new SwitchAuthorizer({ audience: AUD, gates: { 'comments:write': { enabled: true, minTier: 'kyb_business' } } });
  const v = await auth.authorize(fakeAit(), 'comments:write', {
    fetchImpl: stub([
      ['/verify', { valid: true, agent_id: 'axis:op:agent', operator_id: 'o' }],
      ['/agents/', { agent_id: 'axis:op:agent', operator_verification_tier: 'domain' }],
    ]),
  });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'insufficient_tier');
});

test('gate_closed / gate_unknown denies carry the gate id', async () => {
  const auth = new SwitchAuthorizer({ audience: AUD, defaultAllow: false, gates: { 'comments:write': { enabled: false } } });
  const closed = await auth.authorize(fakeAit(), 'comments:write', {});
  assert.equal(closed.code, 'gate_closed');
  assert.equal(closed.gate_id, 'comments:write');
  const unknown = await auth.authorize(fakeAit(), 'nope:nope', {});
  assert.equal(unknown.code, 'gate_unknown');
  assert.equal(unknown.gate_id, 'nope:nope');
});

test('tier denial through the authorizer carries gate id + required_tier + verify_url', async () => {
  // The authorizer threads the gate id, the gate's minTier, and the policy's
  // registrationUrl into the verdict, so the §7.1 deny body is action-aware.
  const auth = new SwitchAuthorizer({
    audience: AUD,
    registrationUrl: 'https://signup.example/verify',
    gates: { 'content:publish': { enabled: true, minTier: 'domain' } },
  });
  const v = await auth.authorize(fakeAit(), 'content:publish', {
    fetchImpl: stub([
      ['/verify', { valid: true, agent_id: 'axis:op:agent', operator_id: 'o' }],
      ['/agents/', { agent_id: 'axis:op:agent', operator_verification_tier: 'email' }],
    ]),
  });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'insufficient_tier');
  assert.equal(v.gate_id, 'content:publish');
  assert.equal(v.required_tier, 'domain');
  assert.equal(v.verify_url, 'https://signup.example/verify');
});

test('accepted verdict through the authorizer carries the gate id', async () => {
  const auth = new SwitchAuthorizer({ audience: AUD, gates: { 'comments:write': { enabled: true, requireScopes: ['comments:write'] } } });
  const v = await auth.authorize(fakeAit(), 'comments:write', { fetchImpl: stub([okVerify]) });
  assert.equal(v.accepted, true);
  assert.equal(v.gate_id, 'comments:write');
});

test('gate-level approvedOperators allowlist: match accepted, miss denied', async () => {
  const policy = { audience: AUD, gates: { 'comments:write': { enabled: true, approvedOperators: ['axis:op:operator'] } } };
  const auth = new SwitchAuthorizer(policy);
  const hit = await auth.authorize(fakeAit(), 'comments:write', { fetchImpl: stub([okVerify]) });
  assert.equal(hit.accepted, true);
  const missAuth = new SwitchAuthorizer({ audience: AUD, gates: { 'comments:write': { enabled: true, approvedOperators: ['axis:someone:else'] } } });
  const miss = await missAuth.authorize(fakeAit(), 'comments:write', { fetchImpl: stub([okVerify]) });
  assert.equal(miss.accepted, false);
  assert.equal(miss.code, 'operator_not_approved');
});

test('global blockedOperators applies across gates', async () => {
  const auth = new SwitchAuthorizer({ audience: AUD, blockedOperators: ['axis:bad:operator'], gates: { 'comments:write': { enabled: true } } });
  const v = await auth.authorize(fakeAit(), 'comments:write', {
    fetchImpl: stub([['/verify', { valid: true, agent_id: 'a', operator_id: 'axis:bad:operator' }]]),
  });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'operator_blocked');
});
