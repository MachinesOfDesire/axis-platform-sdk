import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verifyAgent } from '../src/verify.js';
import { canonicalTier, pickTier } from '../src/client.js';

const AUD = 'comments.example.com';

function b64url(obj) {
  return Buffer.from(JSON.stringify(obj))
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

function fakeAit({ aud = AUD } = {}) {
  const header = b64url({ typ: 'AIT', alg: 'EdDSA' });
  const payload = b64url({ aud, iss: 'axis:op:agent', exp: Math.floor(Date.now() / 1000) + 3600 });
  return `${header}.${payload}.signature`;
}

// Stub fetch that routes by URL substring. Each route returns a Response-like.
function stub(routes) {
  return async (url) => {
    for (const [match, body] of routes) {
      if (String(url).includes(match)) {
        const status = body.__status || 200;
        return {
          status,
          ok: status >= 200 && status < 300,
          text: async () => JSON.stringify(body),
          json: async () => body,
        };
      }
    }
    return { status: 404, ok: false, text: async () => '{}', json: async () => ({}) };
  };
}

test('accepts a valid AIT: matching audience + sufficient delegated scope', async () => {
  const verdict = await verifyAgent(fakeAit(), {
    audience: AUD,
    requireScopes: ['comments:write'],
    fetchImpl: stub([
      ['/verify', { valid: true, agent_id: 'axis:op:agent', operator_id: 'axis:op:operator', delegation_valid: true, effective_scope: ['comments:write'], expires_at: null }],
    ]),
  });
  assert.equal(verdict.accepted, true);
  assert.equal(verdict.agent_id, 'axis:op:agent');
  assert.deepEqual(verdict.effective_scope, ['comments:write']);
});

test('rejects audience mismatch locally, without calling the registry', async () => {
  let called = false;
  const verdict = await verifyAgent(fakeAit({ aud: 'other.example' }), {
    audience: AUD,
    fetchImpl: async () => {
      called = true;
      return { status: 200, text: async () => '{}' };
    },
  });
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.code, 'audience_mismatch');
  assert.equal(called, false);
});

test('rejects a revoked agent (registry valid:false)', async () => {
  const verdict = await verifyAgent(fakeAit(), {
    audience: AUD,
    fetchImpl: stub([
      ['/verify', { valid: false, code: 'agent_revoked', agent_id: 'axis:op:agent', reason: 'Agent status: revoked' }],
    ]),
  });
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.code, 'agent_revoked');
});

test('denies when a required scope is missing from effective_scope', async () => {
  const verdict = await verifyAgent(fakeAit(), {
    audience: AUD,
    requireScopes: ['comments:write', 'admin:users'],
    fetchImpl: stub([
      ['/verify', { valid: true, agent_id: 'a', operator_id: 'o', delegation_valid: true, effective_scope: ['comments:write'] }],
    ]),
  });
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.code, 'insufficient_scope');
  assert.deepEqual(verdict.missing, ['admin:users']);
});

test('denies required scope when there is no valid delegation', async () => {
  const verdict = await verifyAgent(fakeAit(), {
    audience: AUD,
    requireScopes: ['comments:write'],
    fetchImpl: stub([['/verify', { valid: true, agent_id: 'a', operator_id: 'o', delegation_valid: false }]]),
  });
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.code, 'insufficient_scope');
});

test('blocks a blocked operator', async () => {
  const verdict = await verifyAgent(fakeAit(), {
    audience: AUD,
    blockedOperators: ['axis:bad:operator'],
    fetchImpl: stub([['/verify', { valid: true, agent_id: 'a', operator_id: 'axis:bad:operator' }]]),
  });
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.code, 'operator_blocked');
});

test('enforces minTier via the presentation-layer fetch', async () => {
  const verdict = await verifyAgent(fakeAit(), {
    audience: AUD,
    minTier: 'kyb',
    fetchImpl: stub([
      ['/verify', { valid: true, agent_id: 'axis:op:agent', operator_id: 'o' }],
      ['/agents/', { agent_id: 'axis:op:agent', operator_verification_tier: 'domain' }],
    ]),
  });
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.code, 'insufficient_tier');
  assert.equal(verdict.tier, 'domain');
});

test('registry-reported legacy tier is canonicalized on the verdict (aliases in, never out)', async () => {
  // A registry that still reports the pre-migration vocabulary must gate
  // correctly AND must not leak the legacy string back out of the SDK.
  const verdict = await verifyAgent(fakeAit(), {
    audience: AUD,
    minTier: 'kyb',
    fetchImpl: stub([
      ['/verify', { valid: true, agent_id: 'axis:op:agent', operator_id: 'o' }],
      ['/agents/', { agent_id: 'axis:op:agent', operator_verification_tier: 'kyb_organization' }],
    ]),
  });
  assert.equal(verdict.accepted, true);
  assert.equal(verdict.tier, 'kyb');
});

test('legacy minTier alias gates correctly against the canonical tier vocabulary', async () => {
  // A platform still configured with the pre-migration string must accept a
  // registry that reports the canonical value at the same rank.
  const verdict = await verifyAgent(fakeAit(), {
    audience: AUD,
    minTier: 'kyb_individual',
    fetchImpl: stub([
      ['/verify', { valid: true, agent_id: 'axis:op:agent', operator_id: 'o' }],
      ['/agents/', { agent_id: 'axis:op:agent', operator_verification_tier: 'kyc' }],
    ]),
  });
  assert.equal(verdict.accepted, true);
});

test('no token => no_token', async () => {
  const verdict = await verifyAgent(null, { audience: AUD });
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.code, 'no_token');
});

// --- approvedOperators (allowlist) ------------------------------------------

const approvedVerify = (operatorId) => stub([
  ['/verify', { valid: true, agent_id: 'axis:op:agent', operator_id: operatorId, delegation_valid: true, effective_scope: ['content:comment'] }],
]);

test('approvedOperators: operator on the allowlist is accepted', async () => {
  const verdict = await verifyAgent(fakeAit(), {
    audience: AUD,
    approvedOperators: ['axis:good:operator', 'axis:other:operator'],
    fetchImpl: approvedVerify('axis:good:operator'),
  });
  assert.equal(verdict.accepted, true);
  assert.equal(verdict.operator_id, 'axis:good:operator');
});

test('approvedOperators: operator off the allowlist is denied operator_not_approved', async () => {
  const verdict = await verifyAgent(fakeAit(), {
    audience: AUD,
    approvedOperators: ['axis:good:operator'],
    fetchImpl: approvedVerify('axis:stranger:operator'),
  });
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.code, 'operator_not_approved');
  assert.equal(verdict.operator_id, 'axis:stranger:operator');
});

test('approvedOperators absent (null) => no allowlist gating', async () => {
  const verdict = await verifyAgent(fakeAit(), {
    audience: AUD,
    approvedOperators: null,
    fetchImpl: approvedVerify('axis:anyone:operator'),
  });
  assert.equal(verdict.accepted, true);
});

// --- §7.1 v0.3.x deny fields (required_tier / verify_url / gate_id) ----------

test('tier denial carries required_tier (canonicalized) + verify_url + gate_id', async () => {
  const verdict = await verifyAgent(fakeAit(), {
    audience: AUD,
    minTier: 'kyb_business', // legacy alias — the wire field must be canonical
    gateId: 'content:publish',
    registrationUrl: 'https://signup.example/verify',
    fetchImpl: stub([
      ['/verify', { valid: true, agent_id: 'axis:op:agent', operator_id: 'o' }],
      ['/agents/', { agent_id: 'axis:op:agent', operator_verification_tier: 'domain' }],
    ]),
  });
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.code, 'insufficient_tier');
  assert.equal(verdict.required_tier, 'kyb');
  assert.equal(verdict.verify_url, 'https://signup.example/verify');
  assert.equal(verdict.gate_id, 'content:publish');
});

test('tier denial omits verify_url when no registrationUrl is configured', async () => {
  const verdict = await verifyAgent(fakeAit(), {
    audience: AUD,
    minTier: 'kyb',
    fetchImpl: stub([
      ['/verify', { valid: true, agent_id: 'axis:op:agent', operator_id: 'o' }],
      ['/agents/', { agent_id: 'axis:op:agent', operator_verification_tier: 'domain' }],
    ]),
  });
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.required_tier, 'kyb');
  assert.equal(verdict.verify_url, undefined);
});

test('no_token denial carries verify_url when registrationUrl is configured', async () => {
  const verdict = await verifyAgent(null, { audience: AUD, registrationUrl: 'https://signup.example/verify' });
  assert.equal(verdict.code, 'no_token');
  assert.equal(verdict.verify_url, 'https://signup.example/verify');
});

test('accepted verdict carries gate_id when the gate supplied one', async () => {
  const verdict = await verifyAgent(fakeAit(), {
    audience: AUD,
    gateId: 'content:comment',
    fetchImpl: stub([
      ['/verify', { valid: true, agent_id: 'a', operator_id: 'o', delegation_valid: true, effective_scope: [] }],
    ]),
  });
  assert.equal(verdict.accepted, true);
  assert.equal(verdict.gate_id, 'content:comment');
});

// --- tier vocabulary: canonical out, aliases accepted in ---------------------

test('canonicalTier maps legacy aliases to the canonical ladder', () => {
  assert.equal(canonicalTier('email'), 'email');
  assert.equal(canonicalTier('domain'), 'domain');
  assert.equal(canonicalTier('kyc'), 'kyc');
  assert.equal(canonicalTier('kyb'), 'kyb');
  assert.equal(canonicalTier('kyb_individual'), 'kyc');
  assert.equal(canonicalTier('kyb_organization'), 'kyb');
  assert.equal(canonicalTier('kyb_business'), 'kyb');
  assert.equal(canonicalTier(null), null);
  assert.equal(canonicalTier(undefined), null);
});

test('pickTier reads any registry field shape and normalizes to canonical', () => {
  assert.equal(pickTier({ operator_verification_tier: 'kyb_business' }), 'kyb');
  assert.equal(pickTier({ operator: { verification_tier: 'kyb_individual' } }), 'kyc');
  assert.equal(pickTier({ verification_tier: 'domain' }), 'domain');
  assert.equal(pickTier({}), null);
  assert.equal(pickTier(null), null);
});

// --- registry-outage unification (one outage mode, always 503-shaped) --------

test('registry 5xx RESPONSE => registry_error, not verify_failed', async () => {
  const verdict = await verifyAgent(fakeAit(), {
    audience: AUD,
    fetchImpl: stub([['/verify', { __status: 503, error: { message: 'upstream sad' } }]]),
  });
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.code, 'registry_error');
});

test('registry 4xx response stays verify_failed (a real evaluation, not an outage)', async () => {
  const verdict = await verifyAgent(fakeAit(), {
    audience: AUD,
    fetchImpl: stub([['/verify', { __status: 400, error: { message: 'bad token param' } }]]),
  });
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.code, 'verify_failed');
});

test('a hanging registry call times out to registry_error (fail closed)', async () => {
  const hangingFetch = (url, init = {}) =>
    new Promise((_resolve, reject) => {
      if (init.signal) init.signal.addEventListener('abort', () => reject(init.signal.reason || new Error('aborted')));
    });
  const verdict = await verifyAgent(fakeAit(), { audience: AUD, timeoutMs: 25, fetchImpl: hangingFetch });
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.code, 'registry_error');
});

test('registry failure during the tier (enrich) fetch => registry_error, not a throw', async () => {
  let calls = 0;
  const flakyFetch = async (url, init) => {
    calls++;
    if (String(url).includes('/verify')) {
      const body = { valid: true, agent_id: 'axis:op:agent', operator_id: 'o' };
      return { status: 200, ok: true, text: async () => JSON.stringify(body), json: async () => body };
    }
    throw new Error('ECONNREFUSED');
  };
  const verdict = await verifyAgent(fakeAit(), { audience: AUD, minTier: 'kyb', fetchImpl: flakyFetch });
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.code, 'registry_error');
  assert.equal(calls, 2);
});
