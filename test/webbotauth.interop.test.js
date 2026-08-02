/**
 * Web Bot Auth — interoperability against an independent implementation.
 *
 * `webbotauth.test.js` signs with a key it generates itself. That proves the
 * verifier agrees with this SDK's own signer, which is a weaker claim than it
 * looks: a signature base that is wrong in a way the signer shares round-trips
 * perfectly. These vectors come from Cloudflare Research's reference
 * implementation instead, so they only pass if this SDK's reading of RFC 9421
 * and the Web Bot Auth drafts matches someone else's.
 *
 * Two bugs were found this way and are pinned below as named regressions.
 *
 * Hermetic by construction: the key directory is served from the fixture, so a
 * third party's outage can never turn this suite red. The same vectors run
 * against the live directory under `npm run interop:live`.
 *
 * Vectors: github.com/cloudflareresearch/web-bot-auth (Apache-2.0).
 * See test/fixtures/README.md.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import {
  verifyWebBotAuth,
  resolveSignatureAgent,
  parseSignatureInput,
  buildSignatureBase,
} from '../src/webbotauth.js';

const VECTORS = JSON.parse(
  readFileSync(new URL('./fixtures/web-bot-auth-vectors.json', import.meta.url), 'utf8'),
);

/** Serve the vector's own published key at the directory URL the vector names. */
function directoryFor(key) {
  return async () => ({
    ok: true,
    status: 200,
    json: async () => ({ keys: [{ kty: key.kty, crv: key.crv, x: key.x, kid: keyidOf(key) }] }),
  });
}

/**
 * The vectors carry a human-readable `kid` ("test-key-ed25519") while the
 * signature's `keyid` is the JWK thumbprint, which is what a directory must
 * actually publish. Take the thumbprint from the vector's own signature-input
 * rather than recomputing it, so the fixture stays the source of truth.
 */
function keyidOf(key) {
  return key.__keyid;
}

function requestFor(v) {
  const headers = { signature: v.signature, 'signature-input': v.signature_input };
  if (v.signature_agent) headers['signature-agent'] = v.signature_agent;
  return { method: 'GET', url: v.target_url, headers };
}

function prepare(v) {
  const entry = parseSignatureInput(v.signature_input)[0];
  return { ...v, key: { ...v.key, __keyid: String(entry.params.keyid) } };
}

for (const group of ['v1', 'v2']) {
  for (const raw of VECTORS[group]) {
    const v = prepare(raw);
    test(`interop: ${group}/${v.label} verifies against an independent signer`, async () => {
      const verdict = await verifyWebBotAuth(requestFor(v), {
        directoryUrl: 'https://signature-agent.test',
        fetchImpl: directoryFor(v.key),
        now: Math.floor(v.created_ms / 1000) + 10,
      });
      assert.equal(verdict.accepted, true, `refused: ${verdict.code} — ${verdict.reason}`);
      assert.equal(verdict.alg, 'ed25519');
    });
  }
}

test('interop regression: a Dictionary Signature-Agent covered via ;key= verifies', async () => {
  // Was wba_bad_signature. RFC 9421 §2.1.2: a component identifier carrying
  // ;key="k" covers that one re-serialised Dictionary member, not the whole
  // header. Using the whole header builds a different base and the signature
  // silently fails to verify.
  const v = prepare(VECTORS.v2.find((x) => x.signature_input.includes(';key=')));
  assert.ok(v, 'fixture must contain a ;key= vector');

  const entry = parseSignatureInput(v.signature_input)[0];
  const built = buildSignatureBase(entry.components, entry.raw, {
    method: 'GET',
    url: new URL(v.target_url),
    headers: { 'signature-agent': v.signature_agent },
  });
  assert.equal(built.ok, true);
  assert.match(
    built.base,
    /^"signature-agent";key="agent2": "https:\/\/signature-agent\.test"$/m,
    'the covered value must be the member alone, not the whole header',
  );

  const verdict = await verifyWebBotAuth(requestFor(v), {
    directoryUrl: 'https://signature-agent.test',
    fetchImpl: directoryFor(v.key),
    now: Math.floor(v.created_ms / 1000) + 10,
  });
  assert.equal(verdict.accepted, true, `refused: ${verdict.code} — ${verdict.reason}`);
});

test('interop regression: every documented Signature-Agent shape resolves', () => {
  // Was: the Dictionary form parsed as a bare token, so key discovery got a
  // string that is not a URL and the fetch failed before it began.
  for (const c of VECTORS.signature_agent_shapes) {
    const expected = c.entries[0];
    const resolved = resolveSignatureAgent(c.header, { label: expected.label, components: [] });
    assert.ok(resolved, `${c.name}: did not resolve`);
    assert.equal(resolved.uri, expected.uri, `${c.name}: wrong URI`);
    assert.equal(resolved.type, expected.type, `${c.name}: wrong type`);
  }
});

test('a cimd Signature-Agent is refused rather than fetched as a key directory', async () => {
  // An agent card is a different document. Reading one as a JWKS would at best
  // fail confusingly and at worst read attacker-shaped JSON.
  const v = prepare(VECTORS.v1.find((x) => x.signature_agent));
  const verdict = await verifyWebBotAuth(
    {
      ...requestFor(v),
      headers: { ...requestFor(v).headers, 'signature-agent': '"https://signature-agent.test/card";type=cimd' },
    },
    { fetchImpl: directoryFor(v.key), now: Math.floor(v.created_ms / 1000) + 10 },
  );
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.code, 'wba_agent_type_unsupported');
});

test('interop: expiry is enforced against the v1 vectors, which have lapsed', async () => {
  const v = prepare(VECTORS.v1[0]);
  const verdict = await verifyWebBotAuth(requestFor(v), {
    directoryUrl: 'https://signature-agent.test',
    fetchImpl: directoryFor(v.key),
    now: Math.floor(v.expires_ms / 1000) + 3600,
  });
  assert.equal(verdict.accepted, false);
  assert.equal(verdict.code, 'wba_expired');
});
