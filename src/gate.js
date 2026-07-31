/**
 * axisGate — a drop-in request gate for a consuming platform (the verifier).
 *
 * Wrap your handler: pull the AIT off the incoming request, verify it against
 * the registry + your policy, and either let it through or turn it away.
 *
 *   import { axisGate, denialResponse } from 'axis-platform-sdk';
 *
 *   const gate = axisGate({ audience: 'comments.example.com', requireScopes: ['content:comment'] });
 *
 *   export default {
 *     async fetch(request) {
 *       const verdict = await gate(request);
 *       if (!verdict.accepted) return denialResponse(verdict);
 *       // ...verdict.agent_id is verified; proceed.
 *     }
 *   };
 */
import { verifyAgent } from './verify.js';

/**
 * Pull the AIT off a request. Accepts a Fetch API Request, or any object with
 * a `headers` (Headers or plain object) and optional `url`. Looks at, in order:
 * Authorization: Bearer <ait>, X-AXIS-Token, ?ait= query param.
 */
export function extractToken(request) {
  const h = request && request.headers;
  const get = (k) => {
    if (!h) return null;
    if (typeof h.get === 'function') return h.get(k);
    return h[k] || h[k.toLowerCase()] || null;
  };
  const auth = get('authorization') || get('Authorization');
  if (auth && /^Bearer\s+/i.test(auth)) return auth.replace(/^Bearer\s+/i, '').trim();
  const xa = get('x-axis-token') || get('X-AXIS-Token');
  if (xa) return xa;
  try {
    if (request && request.url) {
      const q = new URL(request.url).searchParams.get('ait');
      if (q) return q;
    }
  } catch {
    /* not a URL; ignore */
  }
  return null;
}

/**
 * Build a gate function bound to your platform's policy. Returns
 * `(request) => Promise<verdict>`. This is the canonical name; it mirrors the
 * Express adapter's `axisGate`.
 */
export function axisGate(opts = {}) {
  return async function gate(request) {
    const token = extractToken(request);
    return verifyAgent(token, opts);
  };
}

/**
 * @deprecated Use {@link axisGate}. `aitGate` is retained as an alias for one
 * release and will be removed. Renamed for parity with the Express `axisGate`.
 */
export const aitGate = axisGate;

/**
 * The parameterized `WWW-Authenticate: AXIS` challenge attached to every 401
 * (protocol §7.1). A bare 401 is non-conformant: the challenge tells the agent
 * where to self-serve a usable credential.
 */
export const AXIS_CHALLENGE = 'AXIS realm="axis", discovery="/.well-known/axis-access"';

/**
 * Map the SDK's internal verdict `code` onto the protocol §7.1 deny taxonomy.
 * Each entry carries the HTTP status, the deny `layer`, whether a 401 challenge
 * is required, and — where the §7.1 enum names the condition — the `axis_error`
 * value. The enum is
 * `no_credential | insufficient_verification | insufficient_scope | operator_revoked | agent_revoked | expired`.
 * Conditions outside the enum (wrong-door aud mismatch, this platform's own
 * policy blocks, infrastructure) carry a granular `code` but NO `axis_error`,
 * per the §7.1 layering note. A `code` override renames the machine code where
 * the SDK's internal name differs from the public one.
 */
const DENY_SPEC = {
  // -- credential layer: 401 + challenge ("go get a usable credential") --
  no_token:              { status: 401, challenge: true, layer: 'credential', code: 'no_credential', axis_error: 'no_credential' },
  no_credential:         { status: 401, challenge: true, layer: 'credential', axis_error: 'no_credential' },
  invalid_signature:     { status: 401, challenge: true, layer: 'credential' },
  token_expired:         { status: 401, challenge: true, layer: 'credential', code: 'expired', axis_error: 'expired' },
  expired:               { status: 401, challenge: true, layer: 'credential', axis_error: 'expired' },
  agent_revoked:         { status: 401, challenge: true, layer: 'credential', axis_error: 'agent_revoked' },
  agent_suspended:       { status: 401, challenge: true, layer: 'credential', axis_error: 'agent_revoked' },
  operator_revoked:      { status: 401, challenge: true, layer: 'credential', axis_error: 'operator_revoked' },
  invalid_ait:           { status: 401, challenge: true, layer: 'credential' },
  verify_failed:         { status: 401, challenge: true, layer: 'credential' },
  // -- credential layer: wrong door (no challenge — the same token can never
  //    succeed here, so don't invite a retry) --
  missing_aud:           { status: 403, layer: 'credential', code: 'aud_mismatch' },
  audience_mismatch:     { status: 403, layer: 'credential', code: 'aud_mismatch' },
  // -- scope layer (protocol): insufficient_scope + missing_scopes --
  insufficient_scope:    { status: 403, layer: 'scope', axis_error: 'insufficient_scope' },
  // -- verification layer (protocol): insufficient_verification --
  insufficient_tier:     { status: 403, layer: 'verification', code: 'insufficient_verification', axis_error: 'insufficient_verification' },
  // -- policy layer: this platform's own admission rules (no axis_error) --
  operator_blocked:      { status: 403, layer: 'policy' },
  operator_not_approved: { status: 403, layer: 'policy' },
  // -- infrastructure: never a deny; retryable server-side condition --
  registry_error:        { status: 503, layer: 'infra', code: 'registry_unreachable' },
  verify_error:          { status: 503, layer: 'infra' },
};

/**
 * Resolve a denied verdict into its §7.1 wire shape:
 * `{ status, body, headers, challenge }`. Shared by `denialResponse` (Workers)
 * and the Express adapter so both emit an identical, conformant deny.
 */
export function denialInfo(verdict) {
  const rawCode = (verdict && verdict.code) || 'denied';
  const spec = DENY_SPEC[rawCode] || { status: 403, layer: 'policy' };
  const code = spec.code || rawCode;
  const body = {
    error: (verdict && verdict.reason) || 'Denied',
    code,
    layer: spec.layer,
    reason: (verdict && verdict.reason) || undefined,
  };
  if (spec.axis_error) body.axis_error = spec.axis_error;
  if (rawCode === 'insufficient_scope') {
    body.missing_scopes = (verdict && (verdict.missing || verdict.missing_scopes)) || [];
  }
  // §7.1 v0.3.x additive fields, carried on the verdict when the gate supplied
  // the context: `action` names the refused gate/action id; `required_tier` is
  // the canonical target tier on tier-based denials; `verify_url` is the
  // platform's advertised registration_url when the denial is remediable by
  // verification. All OPTIONAL; consumers that predate them ignore them.
  if (verdict && verdict.gate_id) body.action = verdict.gate_id;
  if (verdict && verdict.required_tier) body.required_tier = verdict.required_tier;
  if (verdict && verdict.verify_url) body.verify_url = verdict.verify_url;
  const headers = { 'Content-Type': 'application/json' };
  if (spec.challenge) headers['WWW-Authenticate'] = AXIS_CHALLENGE;
  return { status: spec.status, body, headers, challenge: !!spec.challenge };
}

/**
 * Turn a denied verdict into a protocol §7.1-conformant HTTP Response.
 *
 * The body carries `axis_error` (the §7.1 enum) wherever the enum names the
 * condition, `missing_scopes` on scope denials, and a granular `code` for
 * diagnostics. 401 credential failures also carry the `WWW-Authenticate: AXIS`
 * challenge. 403 = policy/scope/verification/wrong-door; 503 = infrastructure
 * (registry unreachable — retryable; the agent isn't forbidden, the verifier is
 * down), so callers can back off and retry rather than treat it as rejection.
 */
export function denialResponse(verdict, status) {
  const info = denialInfo(verdict);
  return new Response(
    JSON.stringify(info.body),
    { status: status || info.status, headers: info.headers }
  );
}
