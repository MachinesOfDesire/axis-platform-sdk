import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  verifyWebBotAuth,
  webBotAuthGate,
  parseSignatureInput,
  parseSignatureHeader,
  buildSignatureBase,
  jwkThumbprint,
  fetchKeyDirectory,
  DIRECTORY_PATH,
} from '../src/webbotauth.js';

// ---------------------------------------------------------------------------
// Signing helper — a real Ed25519 signer, so the tests exercise the actual
// crypto path rather than a mocked verdict.
// ---------------------------------------------------------------------------

const enc = new TextEncoder();

function b64(bytes) {
  let bin = '';
  for (const b of new Uint8Array(bytes)) bin += String.fromCharCode(b);
  return btoa(bin);
}

async function makeSigner() {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const pub = await crypto.subtle.exportKey('jwk', kp.publicKey);
  const jwk = { kty: 'OKP', crv: 'Ed25519', x: pub.x };
  const kid = await jwkThumbprint(jwk);
  return { privateKey: kp.privateKey, jwk: { ...jwk, kid, use: 'sig' }, kid };
}

/**
 * Build a signed request. Returns { request, directory } ready to feed the
 * verifier, plus the raw base so tests can assert on it.
 */
async function signRequest(signer, {
  method = 'GET',
  url = 'https://platform.example/api/thing',
  agent = 'https://agent.example',
  components = ['"@authority"', '"signature-agent"'],
  created = Math.floor(Date.now() / 1000),
  expires = Math.floor(Date.now() / 1000) + 3600,
  tag = 'web-bot-auth',
  alg = 'ed25519',
  label = 'sig1',
  extraHeaders = {},
  keyidOverride = null,
} = {}) {
  const headers = { ...extraHeaders };
  if (agent) headers['signature-agent'] = `"${agent}"`;

  const params = [
    `created=${created}`,
    `keyid="${keyidOverride || signer.kid}"`,
    alg ? `alg="${alg}"` : null,
    expires !== null ? `expires=${expires}` : null,
    tag ? `tag="${tag}"` : null,
  ].filter(Boolean).join(';');
  const raw = `(${components.join(' ')});${params}`;

  const built = buildSignatureBase(components, raw, { method, url: new URL(url), headers });
  assert.ok(built.ok, `signature base should build: ${built.missing}`);

  const sig = await crypto.subtle.sign('Ed25519', signer.privateKey, enc.encode(built.base));

  headers['signature-input'] = `${label}=${raw}`;
  headers['signature'] = `${label}=:${b64(sig)}:`;

  return {
    request: { method, url, headers },
    base: built.base,
    directory: { keys: [signer.jwk] },
  };
}

/** A fetch stub that serves a directory document (or fails). */
function directoryFetch(directory, { status = 200, throws = null, expectUrl = null } = {}) {
  return async (url) => {
    if (expectUrl) assert.equal(url, expectUrl);
    if (throws) throw new Error(throws);
    return {
      ok: status >= 200 && status < 300,
      status,
      json: async () => directory,
    };
  };
}

// ---------------------------------------------------------------------------
// Known-answer vectors
// ---------------------------------------------------------------------------

test('jwkThumbprint matches the RFC 8037 A.3 Ed25519 example', async () => {
  const thumb = await jwkThumbprint({
    kty: 'OKP',
    crv: 'Ed25519',
    x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
  });
  assert.equal(thumb, 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k');
});

test('parseSignatureInput handles the documented Web Bot Auth shape', () => {
  const header =
    'sig2=("@authority" "signature-agent");created=1735689600' +
    ';keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519"' +
    ';expires=1735693200;tag="web-bot-auth"';
  const [e] = parseSignatureInput(header);
  assert.equal(e.label, 'sig2');
  assert.deepEqual(e.components, ['"@authority"', '"signature-agent"']);
  assert.equal(e.params.keyid, 'poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U');
  assert.equal(e.params.alg, 'ed25519');
  assert.equal(e.params.tag, 'web-bot-auth');
  assert.equal(e.params.created, 1735689600);
  assert.equal(e.params.expires, 1735693200);
  // The raw value is preserved verbatim for the @signature-params line.
  assert.ok(e.raw.startsWith('("@authority" "signature-agent");created='));
});

test('parseSignatureHeader decodes byte sequences and ignores malformed entries', () => {
  const m = parseSignatureHeader('a=:aGVsbG8=:, b=notbytes, c=:d29ybGQ=:');
  assert.equal(new TextDecoder().decode(m.get('a')), 'hello');
  assert.equal(new TextDecoder().decode(m.get('c')), 'world');
  assert.equal(m.has('b'), false);
});

test('buildSignatureBase resolves derived components per RFC 9421', () => {
  const built = buildSignatureBase(
    ['"@method"', '"@authority"', '"@path"', '"@query"', '"@scheme"', '"x-custom"'],
    '("@method");created=1',
    {
      method: 'post',
      url: new URL('https://Example.COM:443/a/b?x=1'),
      headers: { 'X-Custom': '  spaced  ' },
    },
  );
  assert.ok(built.ok);
  const lines = built.base.split('\n');
  assert.equal(lines[0], '"@method": POST');
  assert.equal(lines[1], '"@authority": example.com');
  assert.equal(lines[2], '"@path": /a/b');
  assert.equal(lines[3], '"@query": ?x=1');
  assert.equal(lines[4], '"@scheme": https');
  assert.equal(lines[5], '"x-custom": spaced');
  assert.equal(lines[6], '"@signature-params": ("@method");created=1');
});

test('buildSignatureBase reports a covered component the request does not carry', () => {
  const built = buildSignatureBase(['"x-absent"'], '("x-absent")', {
    method: 'GET', url: new URL('https://e.example/'), headers: {},
  });
  assert.equal(built.ok, false);
  assert.equal(built.missing, 'x-absent');
});

// ---------------------------------------------------------------------------
// End-to-end: sign, then verify
// ---------------------------------------------------------------------------

test('a correctly signed request verifies', async () => {
  const signer = await makeSigner();
  const { request, directory } = await signRequest(signer);

  const v = await verifyWebBotAuth(request, {
    fetchImpl: directoryFetch(directory, { expectUrl: `https://agent.example${DIRECTORY_PATH}` }),
  });

  assert.equal(v.accepted, true, v.reason);
  assert.equal(v.keyid, signer.kid);
  assert.equal(v.signature_agent, 'https://agent.example');
  assert.equal(v.alg, 'ed25519');
});

test('tampering with a covered component fails the signature', async () => {
  const signer = await makeSigner();
  const { request, directory } = await signRequest(signer);
  request.url = 'https://someone-else.example/api/thing'; // @authority was signed

  const v = await verifyWebBotAuth(request, { fetchImpl: directoryFetch(directory) });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'wba_bad_signature');
});

test('a signature from a different key fails', async () => {
  const signer = await makeSigner();
  const impostor = await makeSigner();
  const { request } = await signRequest(signer);
  // Directory publishes the impostor's key under the real signer's kid.
  const directory = { keys: [{ ...impostor.jwk, kid: signer.kid }] };

  const v = await verifyWebBotAuth(request, { fetchImpl: directoryFetch(directory) });
  assert.equal(v.accepted, false);
  // The thumbprint check catches this before the signature check does, which is
  // the stronger failure: the directory is misrepresenting its own key.
  assert.equal(v.code, 'wba_keyid_mismatch');
});

test('a request with no signature headers is refused as absent, not as bad', async () => {
  const v = await verifyWebBotAuth({ method: 'GET', url: 'https://e.example/', headers: {} });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'wba_absent');
});

test('a signature not tagged web-bot-auth is ignored', async () => {
  const signer = await makeSigner();
  const { request, directory } = await signRequest(signer, { tag: 'some-other-purpose' });
  const v = await verifyWebBotAuth(request, { fetchImpl: directoryFetch(directory) });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'wba_no_tagged_signature');
});

test('an expired signature is refused', async () => {
  const signer = await makeSigner();
  const now = Math.floor(Date.now() / 1000);
  const { request, directory } = await signRequest(signer, { created: now - 7200, expires: now - 3600 });
  const v = await verifyWebBotAuth(request, { fetchImpl: directoryFetch(directory) });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'wba_expired');
});

test('a signature created in the future is refused', async () => {
  const signer = await makeSigner();
  const now = Math.floor(Date.now() / 1000);
  const { request, directory } = await signRequest(signer, { created: now + 7200, expires: now + 9000 });
  const v = await verifyWebBotAuth(request, { fetchImpl: directoryFetch(directory) });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'wba_not_yet_valid');
});

test('maxAgeSeconds refuses a stale but unexpired signature', async () => {
  const signer = await makeSigner();
  const now = Math.floor(Date.now() / 1000);
  const { request, directory } = await signRequest(signer, { created: now - 600, expires: now + 3600 });
  const fresh = await verifyWebBotAuth(request, { fetchImpl: directoryFetch(directory) });
  assert.equal(fresh.accepted, true, fresh.reason);

  const stale = await verifyWebBotAuth(request, { fetchImpl: directoryFetch(directory), maxAgeSeconds: 60 });
  assert.equal(stale.accepted, false);
  assert.equal(stale.code, 'wba_expired');
});

test('a missing expires parameter is refused by default and allowed when opted out', async () => {
  const signer = await makeSigner();
  const { request, directory } = await signRequest(signer, { expires: null });

  const strict = await verifyWebBotAuth(request, { fetchImpl: directoryFetch(directory) });
  assert.equal(strict.accepted, false);
  assert.equal(strict.code, 'wba_malformed');

  const lax = await verifyWebBotAuth(request, { fetchImpl: directoryFetch(directory), requireExpires: false });
  assert.equal(lax.accepted, true, lax.reason);
});

test('an unsupported algorithm is refused', async () => {
  const signer = await makeSigner();
  const { request, directory } = await signRequest(signer, { alg: 'rsa-pss-sha512' });
  const v = await verifyWebBotAuth(request, { fetchImpl: directoryFetch(directory) });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'wba_unsupported_alg');
});

test('Signature-Agent must itself be covered by the signature', async () => {
  const signer = await makeSigner();
  // Sign only @authority, but still send the Signature-Agent header — an
  // intermediary could otherwise swap it and redirect key discovery.
  const { request, directory } = await signRequest(signer, { components: ['"@authority"'] });
  const v = await verifyWebBotAuth(request, { fetchImpl: directoryFetch(directory) });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'wba_agent_unsigned');
});

test('a key absent from the directory is refused', async () => {
  const signer = await makeSigner();
  const other = await makeSigner();
  const { request } = await signRequest(signer);
  const v = await verifyWebBotAuth(request, { fetchImpl: directoryFetch({ keys: [other.jwk] }) });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'wba_key_not_found');
});

test('allowedAgents rejects an unlisted signing agent', async () => {
  const signer = await makeSigner();
  const { request, directory } = await signRequest(signer);
  const v = await verifyWebBotAuth(request, {
    fetchImpl: directoryFetch(directory),
    allowedAgents: ['https://someone-we-trust.example'],
  });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'wba_agent_not_allowed');
});

test('allowedAgents accepts a listed agent, matched by origin', async () => {
  const signer = await makeSigner();
  const { request, directory } = await signRequest(signer);
  const v = await verifyWebBotAuth(request, {
    fetchImpl: directoryFetch(directory),
    allowedAgents: ['https://agent.example/anything'],
  });
  assert.equal(v.accepted, true, v.reason);
});

test('a pinned directoryUrl overrides Signature-Agent', async () => {
  const signer = await makeSigner();
  const { request, directory } = await signRequest(signer);
  const v = await verifyWebBotAuth(request, {
    directoryUrl: `https://pinned.example${DIRECTORY_PATH}`,
    fetchImpl: directoryFetch(directory, { expectUrl: `https://pinned.example${DIRECTORY_PATH}` }),
  });
  assert.equal(v.accepted, true, v.reason);
});

// ---------------------------------------------------------------------------
// Outage posture — an unreachable directory is never a credential failure
// ---------------------------------------------------------------------------

test('an unreachable directory denies as retryable infrastructure error', async () => {
  const signer = await makeSigner();
  const { request } = await signRequest(signer);
  const v = await verifyWebBotAuth(request, {
    fetchImpl: directoryFetch(null, { throws: 'ECONNREFUSED' }),
  });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'wba_directory_error');
  assert.equal(v.retryable, true);
});

test('a 5xx from the directory denies as retryable, not as a bad signature', async () => {
  const signer = await makeSigner();
  const { request, directory } = await signRequest(signer);
  const v = await verifyWebBotAuth(request, { fetchImpl: directoryFetch(directory, { status: 503 }) });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'wba_directory_error');
  assert.equal(v.retryable, true);
});

test('fetchKeyDirectory refuses a non-https origin', async () => {
  const r = await fetchKeyDirectory('http://insecure.example', { fetchImpl: async () => { throw new Error('should not fetch'); } });
  assert.equal(r.ok, false);
  assert.match(r.error, /https/);
});

test('fetchKeyDirectory uses a cache when one is supplied', async () => {
  const signer = await makeSigner();
  let calls = 0;
  const fetchImpl = async () => { calls++; return { ok: true, status: 200, json: async () => ({ keys: [signer.jwk] }) }; };
  const store = new Map();
  const cache = { get: (k) => store.get(k), set: (k, v) => store.set(k, v) };

  await fetchKeyDirectory('https://agent.example', { fetchImpl, cache });
  const second = await fetchKeyDirectory('https://agent.example', { fetchImpl, cache });
  assert.equal(calls, 1);
  assert.equal(second.cached, true);
});

// ---------------------------------------------------------------------------
// Composition with AXIS
// ---------------------------------------------------------------------------

test('gate mode "either" accepts a Web Bot Auth signature with no AIT', async () => {
  const signer = await makeSigner();
  const { request, directory } = await signRequest(signer);
  const v = await webBotAuthGate(request, {
    mode: 'either',
    verifyAxis: async () => ({ accepted: false, reason: 'no token', code: 'axis_absent' }),
    webBotAuth: { fetchImpl: directoryFetch(directory) },
  });
  assert.equal(v.accepted, true);
  assert.equal(v.web_bot_auth.accepted, true);
});

test('gate mode "either" accepts a valid AIT with no signature', async () => {
  const v = await webBotAuthGate({ method: 'GET', url: 'https://e.example/', headers: {} }, {
    mode: 'either',
    verifyAxis: async () => ({ accepted: true, agent_id: 'agent_1' }),
  });
  assert.equal(v.accepted, true);
  assert.equal(v.web_bot_auth.code, 'wba_absent');
});

test('gate mode "both" requires the signature as well as the AIT', async () => {
  const v = await webBotAuthGate({ method: 'GET', url: 'https://e.example/', headers: {} }, {
    mode: 'both',
    verifyAxis: async () => ({ accepted: true, agent_id: 'agent_1' }),
  });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'wba_absent');
});

test('gate mode "axis" ignores a valid signature when the AIT is bad', async () => {
  const signer = await makeSigner();
  const { request, directory } = await signRequest(signer);
  const v = await webBotAuthGate(request, {
    mode: 'axis',
    verifyAxis: async () => ({ accepted: false, reason: 'revoked', code: 'agent_revoked' }),
    webBotAuth: { fetchImpl: directoryFetch(directory) },
  });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'agent_revoked');
  // The signature is still recorded — it is evidence even when insufficient.
  assert.equal(v.web_bot_auth.accepted, true);
});

test('gate mode "either" prefers the actionable AXIS refusal when both fail', async () => {
  const v = await webBotAuthGate({ method: 'GET', url: 'https://e.example/', headers: {} }, {
    mode: 'either',
    verifyAxis: async () => ({ accepted: false, reason: 'tier too low', code: 'tier_insufficient', verify_url: 'https://x.example/verify' }),
  });
  assert.equal(v.accepted, false);
  assert.equal(v.code, 'tier_insufficient');
});

// ---------------------------------------------------------------------------
// Interop shapes
// ---------------------------------------------------------------------------

test('headers may be a Headers instance', async () => {
  const signer = await makeSigner();
  const { request, directory } = await signRequest(signer);
  const h = new Headers();
  for (const [k, v] of Object.entries(request.headers)) h.set(k, v);

  const v = await verifyWebBotAuth({ method: request.method, url: request.url, headers: h }, {
    fetchImpl: directoryFetch(directory),
  });
  assert.equal(v.accepted, true, v.reason);
});

test('a request carrying two signatures picks the web-bot-auth one', async () => {
  const signer = await makeSigner();
  const { request, directory } = await signRequest(signer, { label: 'wba' });
  // Prepend an unrelated signature with a different tag and label.
  request.headers['signature-input'] =
    `other=("@method");created=1;keyid="x";tag="something-else", ${request.headers['signature-input']}`;
  request.headers['signature'] = `other=:AAAA:, ${request.headers['signature']}`;

  const v = await verifyWebBotAuth(request, { fetchImpl: directoryFetch(directory) });
  assert.equal(v.accepted, true, v.reason);
  assert.equal(v.label, 'wba');
});
