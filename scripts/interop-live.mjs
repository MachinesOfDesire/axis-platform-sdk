#!/usr/bin/env node
/**
 * Live Web Bot Auth interop check.
 *
 * Runs the committed third-party vectors against REAL key directories on the
 * public internet, with nothing mocked. Two things get exercised that the
 * hermetic suite cannot:
 *
 *   1. Real directories parse, and their published `kid` really is the RFC 8037
 *      thumbprint this SDK computes. A directory that disagreed would make
 *      every signature from that signer fail as `wba_keyid_mismatch`.
 *   2. Signatures produced by an independent implementation verify against a
 *      key fetched live over the network.
 *
 * Deliberately NOT part of `npm test`: someone else's outage is not a defect in
 * this repository. Run it when touching the verifier, and before a release.
 *
 *   npm run interop:live
 */
import { readFileSync } from 'node:fs';
import { verifyWebBotAuth, fetchKeyDirectory, jwkThumbprint } from '../src/webbotauth.js';

/** Directories known to publish Web Bot Auth keys. */
const DIRECTORIES = [
  { name: 'Cloudflare Research example', url: 'https://http-message-signatures-example.research.cloudflare.com' },
  { name: 'ChatGPT', url: 'https://chatgpt.com' },
];

/** The vectors sign with the key the Cloudflare example publishes. */
const VECTOR_DIRECTORY = DIRECTORIES[0].url;

const VECTORS = JSON.parse(
  readFileSync(new URL('../test/fixtures/web-bot-auth-vectors.json', import.meta.url), 'utf8'),
);

let failures = 0;
const report = (ok, line) => { if (!ok) failures++; console.log(`${ok ? 'ok  ' : 'FAIL'}  ${line}`); };

console.log('# Live key directories\n');
for (const d of DIRECTORIES) {
  const res = await fetchKeyDirectory(d.url);
  if (!res.ok) {
    // Unreachable is reported, not silently tolerated, but see the note below.
    report(false, `${d.name}: ${res.error}`);
    continue;
  }
  report(res.keys.length > 0, `${d.name}: ${res.keys.length} key(s)`);
  for (const k of res.keys) {
    if (k.kty !== 'OKP' || k.crv !== 'Ed25519') { report(false, `  ${k.kid}: not an Ed25519 OKP key`); continue; }
    const thumb = await jwkThumbprint(k);
    report(thumb === k.kid, `  kid is the RFC 8037 thumbprint (${String(k.kid).slice(0, 12)}…)`);
    try {
      await crypto.subtle.importKey('jwk', { kty: 'OKP', crv: 'Ed25519', x: k.x }, { name: 'Ed25519' }, false, ['verify']);
      report(true, '  key imports via WebCrypto');
    } catch (e) { report(false, `  key does not import: ${e.message}`); }
  }
}

console.log('\n# Third-party vectors against a live directory\n');
for (const group of ['v1', 'v2']) {
  for (const v of VECTORS[group]) {
    const headers = { signature: v.signature, 'signature-input': v.signature_input };
    if (v.signature_agent) headers['signature-agent'] = v.signature_agent;
    const verdict = await verifyWebBotAuth(
      { method: 'GET', url: v.target_url, headers },
      { directoryUrl: VECTOR_DIRECTORY, now: Math.floor(v.created_ms / 1000) + 10 },
    );
    report(
      verdict.accepted,
      `${group}/${v.label}${verdict.accepted ? '' : ` — ${verdict.code}: ${verdict.reason}`}`,
    );
  }
}

console.log(`\n${failures === 0 ? 'All live interop checks passed.' : `${failures} check(s) failed.`}`);
// A directory outage should not be mistaken for a verifier defect, so this
// exits non-zero only to draw attention — read the failures before acting.
process.exit(failures === 0 ? 0 : 1);
