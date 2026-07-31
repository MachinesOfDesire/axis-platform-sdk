/**
 * verifyAgent — the one function that matters.
 *
 * An AXIS agent shows up at your platform and presents an AIT. This calls the
 * registry to verify it (signature + revocation + delegation chain, all done
 * server-side), then applies YOUR platform's gate: audience match, required
 * scopes, blocked/approved operators, minimum verification tier. Returns a
 * single structured verdict you can act on.
 *
 * Trust model notes:
 *  - The registry's `effective_scope` (returned when a valid delegation is
 *    presented) is the trustworthy, chain-walked scope. The AIT's self-declared
 *    `scope` is NOT trusted. An agent acting on its own identity with no
 *    delegation has NO proven scope, so any non-empty `requireScopes` denies it.
 *  - Audience is matched locally: the registry only checks that `aud` exists,
 *    not that it equals your platform. That check is yours.
 *  - Registry outages are never a rejection of the agent. Any infrastructure
 *    failure on the registry call — unreachable, timed out, or a 5xx response —
 *    denies as `registry_error` (503, retryable), never as a credential
 *    failure. One outage mode; the agent is not told its credential is bad.
 */
import { decodeAitPayload } from './decode.js';
import { coversAll } from './scope.js';
import { registryGet, enrich, canonicalTier, TIER_RANK, DEFAULT_REGISTRY } from './client.js';

/**
 * @param {string} token  The AIT the agent presented.
 * @param {object} opts
 * @param {string} [opts.audience]          Your platform's audience id. If set, the AIT's `aud` must equal it.
 * @param {string[]} [opts.requireScopes]   Scopes the agent must hold (checked against trustworthy effective_scope).
 * @param {string} [opts.minTier]           Minimum operator verification tier (email|domain|kyc|kyb).
 * @param {string[]} [opts.blockedOperators] Operator ids to reject outright.
 * @param {string[]|null} [opts.approvedOperators] If set, only these operator ids are accepted.
 * @param {string} [opts.gateId]            The gate/action id this verification is for. Carried onto the
 *                                          verdict as `gate_id`; a §7.1 deny body names it as `action`.
 * @param {string} [opts.registrationUrl]   The platform's advertised `registration_url` (§7). When set,
 *                                          verification-remediable denials carry it as `verify_url` (§7.1).
 * @param {number} [opts.timeoutMs]         Registry-call timeout in ms (default 5000; 0 disables).
 *                                          Timeout ⇒ `registry_error` (fail closed, 503-retryable).
 * @param {string} [opts.registryBaseUrl]   Defaults to https://registry.axisprime.ai
 * @param {function} [opts.fetchImpl]       Injectable fetch (testing).
 * @returns {Promise<object>} verdict: { accepted, reason?, code?, agent_id?, operator_id?, effective_scope?, delegation_valid?, tier?, expires_at?, gate_id?, required_tier?, verify_url? }
 */
export async function verifyAgent(token, opts = {}) {
  const {
    audience,
    requireScopes = [],
    minTier,
    blockedOperators = [],
    approvedOperators = null,
    gateId = null,
    registrationUrl = null,
    timeoutMs,
    registryBaseUrl = DEFAULT_REGISTRY,
    fetchImpl = fetch,
  } = opts;

  const deny = (reason, code, extra = {}) =>
    ({ accepted: false, reason, code, ...(gateId ? { gate_id: gateId } : {}), ...extra });

  if (!token) {
    return deny('No AIT presented', 'no_token', registrationUrl ? { verify_url: registrationUrl } : {});
  }

  // 1. Audience: the agent must have addressed THIS platform.
  if (audience) {
    const payload = decodeAitPayload(token);
    if (!payload || !payload.aud) return deny('AIT is missing an audience (aud) claim', 'missing_aud');
    if (payload.aud !== audience) {
      return deny(`AIT audience '${payload.aud}' does not match this platform ('${audience}')`, 'audience_mismatch');
    }
  }

  // 2. Registry verification (signature + revocation + chain walk).
  let res;
  try {
    res = await registryGet(registryBaseUrl, `/verify?token=${encodeURIComponent(token)}`, { fetchImpl, timeoutMs });
  } catch {
    // Unreachable or timed out. Fail closed, but as infrastructure (503) — the
    // agent's credential was never evaluated, so this must not read as a 401.
    return deny('Registry unreachable', 'registry_error');
  }
  const body = res.body || {};
  if (res.status >= 500) {
    // A registry 5xx is the same outage mode as a failed fetch: the credential
    // was not evaluated. registry_error (503), never verify_failed (401).
    return deny('Registry error', 'registry_error');
  }
  if (res.status !== 200) {
    return deny(body?.error?.message || 'Verification request failed', body?.error?.code || 'verify_failed');
  }
  if (body.valid !== true) {
    // valid:false carries a stable `code` (invalid_signature|token_expired|agent_revoked|agent_suspended).
    return deny(body.reason || 'AIT is not valid', body.code || 'invalid_ait', { agent_id: body.agent_id });
  }

  const agentId = body.agent_id;
  const operatorId = body.operator_id;

  // 3. Operator allow / block.
  if (blockedOperators.includes(operatorId)) {
    return deny('Operator is blocked at this platform', 'operator_blocked', { agent_id: agentId, operator_id: operatorId });
  }
  if (approvedOperators && !approvedOperators.includes(operatorId)) {
    return deny('Operator is not on this platform\'s approved list', 'operator_not_approved', { agent_id: agentId, operator_id: operatorId });
  }

  // 4. Scope. Trustworthy scope is effective_scope, and only when the
  // delegation actually validated. A direct AIT (no valid delegation) has
  // no proven scope.
  const delegationValid = body.delegation_valid === true;
  const grantedScopes = delegationValid && Array.isArray(body.effective_scope) ? body.effective_scope : [];
  if (requireScopes.length) {
    const check = delegationValid ? coversAll(grantedScopes, requireScopes) : { ok: false, missing: requireScopes };
    if (!check.ok) {
      return deny(`Missing required scope(s): ${check.missing.join(', ')}`, 'insufficient_scope', {
        agent_id: agentId,
        operator_id: operatorId,
        effective_scope: grantedScopes,
        missing: check.missing,
      });
    }
  }

  // 5. Minimum tier (optional; needs a presentation-layer fetch).
  let tier = null;
  if (minTier) {
    let info;
    try {
      info = await enrich(agentId, token, { registryBaseUrl, fetchImpl, timeoutMs });
    } catch {
      // Same outage rule as step 2: an unreachable/timed-out registry during
      // the tier fetch is infrastructure, not a tier denial. Fail closed.
      return deny('Registry unreachable', 'registry_error', { agent_id: agentId, operator_id: operatorId });
    }
    tier = info.tier;
    if ((TIER_RANK[tier] || 0) < (TIER_RANK[minTier] || 0)) {
      // §7.1: a tier-based denial names the target tier (`required_tier`,
      // canonical vocabulary) and, when advertised, the verification on-ramp
      // (`verify_url`) — the refused party learns the fix with zero inference.
      return deny(`Operator tier '${tier || 'unknown'}' is below the required '${minTier}'`, 'insufficient_tier', {
        agent_id: agentId,
        operator_id: operatorId,
        tier,
        required_tier: canonicalTier(minTier),
        ...(registrationUrl ? { verify_url: registrationUrl } : {}),
      });
    }
  }

  return {
    accepted: true,
    agent_id: agentId,
    operator_id: operatorId,
    effective_scope: grantedScopes,
    delegation_valid: delegationValid,
    tier,
    expires_at: body.expires_at || null,
    ...(gateId ? { gate_id: gateId } : {}),
  };
}
