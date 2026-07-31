import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildActionsManifest, buildAccessDocument } from '../src/manifest.js';

const AUD = 'comments.example.com';

const policy = {
  audience: AUD,
  defaultAllow: false,
  registrationUrl: 'https://signup.example/verify',
  blockedOperators: ['axis:bad:operator'],
  gates: {
    'content:comment': { enabled: true, requireScopes: ['content:comment'] },
    'content:publish': { enabled: true, requireScopes: ['content:publish'], minTier: 'domain' },
    'admin:users': { enabled: false, requireScopes: ['admin:users'] },
  },
};

test('actions[] is generated from enabled gates only (closed gates are not actions)', () => {
  const actions = buildActionsManifest(policy);
  assert.deepEqual(actions.map((a) => a.id), ['content:comment', 'content:publish']);
  assert.deepEqual(actions[0].required_scopes, ['content:comment']);
  assert.deepEqual(actions[1].required_scopes, ['content:publish']);
});

test('per-action min_tier comes from the gate and is canonicalized', () => {
  const actions = buildActionsManifest({
    gates: {
      'a:one': { enabled: true, minTier: 'domain' },
      'a:two': { enabled: true, minTier: 'kyb_business' }, // legacy alias
      'a:three': { enabled: true },
    },
  });
  assert.equal(actions.find((a) => a.id === 'a:one').min_tier, 'domain');
  assert.equal(actions.find((a) => a.id === 'a:two').min_tier, 'kyb');
  assert.equal(actions.find((a) => a.id === 'a:three').min_tier, undefined);
});

test('advisory fields come from the details map, never from the policy', () => {
  const actions = buildActionsManifest(policy, {
    details: {
      'content:comment': {
        description: 'Post a comment',
        method: 'POST',
        path: '/comments',
        auth: { header: 'X-AXIS-Token', scheme: 'AIT' },
        responses: { '201': 'created' },
        // enforced fields in details must NOT override the policy
        required_scopes: ['something:else'],
        min_tier: 'kyb',
      },
    },
  });
  const entry = actions.find((a) => a.id === 'content:comment');
  assert.equal(entry.method, 'POST');
  assert.equal(entry.path, '/comments');
  assert.equal(entry.description, 'Post a comment');
  assert.deepEqual(entry.auth, { header: 'X-AXIS-Token', scheme: 'AIT' });
  assert.deepEqual(entry.responses, { '201': 'created' });
  assert.deepEqual(entry.required_scopes, ['content:comment'], 'enforced scopes come from the policy');
  assert.equal(entry.min_tier, undefined, 'details cannot invent a min_tier the gate does not enforce');
});

test('buildAccessDocument derives site-level fields from the enforced policy', () => {
  const doc = buildAccessDocument(policy, { platformId: AUD });
  assert.equal(doc.axis_version, '0.3');
  assert.equal(doc.platform_id, AUD);
  assert.equal(doc.audience, AUD);
  // Site minimum = the LOWEST tier any enabled action accepts. content:comment
  // has no min_tier (any registered operator), so the floor is email.
  assert.equal(doc.access_policy.minimum_verification_level, 'email');
  assert.deepEqual(doc.access_policy.required_scopes.sort(), ['content:comment', 'content:publish']);
  assert.equal(doc.access_policy.allow_unverified, false);
  assert.equal(doc.access_policy.registration_url, 'https://signup.example/verify');
  assert.equal(doc.actions.length, 2);
});

test('site minimum_verification_level rises only when every action gates higher', () => {
  const doc = buildAccessDocument({
    audience: AUD,
    gates: {
      'a:one': { enabled: true, minTier: 'kyc' },
      'a:two': { enabled: true, minTier: 'kyb' },
    },
  });
  assert.equal(doc.access_policy.minimum_verification_level, 'kyc');
});

test('enforced operator lists are not republished in the document', () => {
  const doc = buildAccessDocument(policy);
  assert.equal(doc.access_policy.blocked_operators, undefined);
  assert.equal(doc.access_policy.approved_operators, undefined);
  assert.equal(JSON.stringify(doc).includes('axis:bad:operator'), false);
});

test('a policy with no gates yields a valid document with no actions field', () => {
  const doc = buildAccessDocument({ audience: AUD });
  assert.equal(doc.actions, undefined);
  assert.equal(doc.access_policy.minimum_verification_level, 'email');
  assert.deepEqual(doc.access_policy.required_scopes, []);
});

test('optional document fields: proof_of_possession, updated_at, axisVersion override', () => {
  const doc = buildAccessDocument(policy, {
    axisVersion: '0.3',
    proofOfPossession: 'bearer_allowed',
    updatedAt: '2026-07-30T00:00:00Z',
  });
  assert.equal(doc.proof_of_possession, 'bearer_allowed');
  assert.equal(doc.updated_at, '2026-07-30T00:00:00Z');
});
