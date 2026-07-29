/**
 * Thin registry-call helpers. The registry does the cryptographic heavy
 * lifting (signature, revocation, delegation chain walk) at its public
 * endpoints; these wrappers just call them.
 */

import { SDK_VERSION } from './version.js';

export const DEFAULT_REGISTRY = 'https://registry.axisprime.ai';

/**
 * GET a registry path. `fetchImpl` is injectable for testing. Returns
 * { status, body } where body is the parsed JSON (or { raw } if not JSON).
 *
 * Every registry request carries `X-AXIS-SDK-Version` so the registry can do
 * version-aware handling later. Additive + observability-only — the registry
 * ignores it today, and it merges with (never overrides) any caller headers.
 */
export async function registryGet(base, path, { headers, fetchImpl = fetch } = {}) {
  const mergedHeaders = { 'X-AXIS-SDK-Version': SDK_VERSION, ...(headers || {}) };
  const res = await fetchImpl(`${base}${path}`, { headers: mergedHeaders });
  const text = await res.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    body = { raw: text };
  }
  return { status: res.status, body };
}

/**
 * Tier rank for minimum-tier gating. Higher = stronger verification.
 * The canonical AXIS ladder is `email | domain | kyc | kyb`.
 *
 * The suffixed values are transitional read-aliases for the pre-migration
 * registry vocabulary (`kyb_individual` / `kyb_organization` / the doc-only
 * `kyb_business`), so gating stays correct against a registry on either side
 * of its vocabulary migration and existing `minTier` configs keep working.
 * They will be removed in a future major version.
 */
export const TIER_RANK = {
  email: 1,
  domain: 2,
  kyc: 3,
  kyb: 4,
  kyb_individual: 3,   // legacy alias for kyc
  kyb_organization: 4, // legacy alias for kyb
  kyb_business: 4,     // legacy alias for kyb
};

/**
 * Resolve an agent's presentation layer (display_name, operator verification
 * tier, etc.). Pass the agent's AIT to unlock the presentation layer; without
 * it you get only the public layer.
 *
 * @returns {{ agent_id, did, display_name, tier, status, raw }}
 */
export async function enrich(agentId, token, { registryBaseUrl = DEFAULT_REGISTRY, fetchImpl = fetch } = {}) {
  const headers = token ? { Authorization: `Bearer ${token}` } : undefined;
  const { body } = await registryGet(registryBaseUrl, `/agents/${encodeURIComponent(agentId)}`, { headers, fetchImpl });
  return {
    agent_id: body.agent_id || agentId,
    did: body.did || null,
    display_name: body.display_name || null,
    tier: pickTier(body),
    status: body.status || null,
    raw: body,
  };
}

/**
 * Read an operator's verification tier from a resolved agent record.
 * Defensive across the field shapes the registry uses for the tier.
 */
export function pickTier(agentBody) {
  if (!agentBody) return null;
  return (
    agentBody.operator_verification_tier ||
    (agentBody.operator && agentBody.operator.verification_tier) ||
    agentBody.verification_tier ||
    null
  );
}

/**
 * Load a platform's published access policy (`/.well-known/axis-access`).
 * Useful if you want your gate to read its own door policy rather than
 * hard-coding it.
 */
export async function loadAccessPolicy(platformBaseUrl, { fetchImpl = fetch } = {}) {
  const base = String(platformBaseUrl || '').replace(/\/$/, '');
  const res = await fetchImpl(`${base}/.well-known/axis-access`);
  if (!res.ok) throw new Error(`axis-access fetch failed: ${res.status}`);
  return res.json();
}
