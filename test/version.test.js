import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { SDK_VERSION, SDK_USER_AGENT } from '../src/version.js';
import { registryGet } from '../src/client.js';

const pkg = JSON.parse(
  readFileSync(fileURLToPath(new URL('../package.json', import.meta.url)), 'utf8'),
);

test('SDK_VERSION matches package.json version', () => {
  assert.equal(SDK_VERSION, pkg.version);
});

test('SDK_USER_AGENT is the conventional product/version token', () => {
  assert.equal(SDK_USER_AGENT, `axis-platform-sdk/${SDK_VERSION}`);
});

test('registryGet sends X-AXIS-SDK-Version on every registry request', async () => {
  let seen = null;
  const fetchImpl = async (_url, opts) => {
    seen = opts;
    return { status: 200, ok: true, text: async () => '{}', json: async () => ({}) };
  };
  await registryGet('https://registry.example', '/verify?token=x', { fetchImpl });
  assert.ok(seen && seen.headers, 'options.headers must be present');
  assert.equal(seen.headers['X-AXIS-SDK-Version'], SDK_VERSION);
});

test('registryGet preserves caller headers alongside the version header', async () => {
  let seen = null;
  const fetchImpl = async (_url, opts) => {
    seen = opts;
    return { status: 200, ok: true, text: async () => '{}', json: async () => ({}) };
  };
  await registryGet('https://registry.example', '/agents/x', {
    headers: { Authorization: 'Bearer tok' },
    fetchImpl,
  });
  assert.equal(seen.headers.Authorization, 'Bearer tok');
  assert.equal(seen.headers['X-AXIS-SDK-Version'], SDK_VERSION);
});
