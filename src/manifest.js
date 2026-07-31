/**
 * Well-known document generator — the §7.2 per-action `actions[]` manifest,
 * derived FROM the enforced gate policy.
 *
 * A hand-written `/.well-known/axis-access` document and an enforced
 * SwitchAuthorizer policy are two separately-maintained literals with nothing
 * keeping them in sync. They drift, and drift has a failure mode in each
 * direction: the document advertises requirements the gate does not enforce
 * (over-promising), or the gate enforces requirements the document does not
 * advertise (denials the §7.1 funnel cannot explain). Protocol §7.2 therefore
 * RECOMMENDS generating the published document from the enforced policy —
 * these helpers do exactly that, so the advertisement is true by construction.
 *
 *   import { SwitchAuthorizer, buildAccessDocument } from 'axis-platform-sdk';
 *
 *   const door = new SwitchAuthorizer({ audience, registrationUrl, gates: { ... } });
 *   // GET /.well-known/axis-access
 *   respondJson(buildAccessDocument(door.policy, {
 *     details: { 'content:comment': { method: 'POST', path: '/comments' } },
 *   }));
 *
 * Enforced fields (id, required_scopes, min_tier) always come from the policy.
 * Advisory/presentation fields (description, method, path, auth, request,
 * responses) are not part of the enforced policy, so they come from the
 * caller's `details` map — the generator never invents them.
 */
import { TIER_RANK, canonicalTier } from './client.js';

/** The §7.2 advisory per-entry fields a caller may supply via `details`. */
const ADVISORY_FIELDS = ['description', 'method', 'path', 'auth', 'request', 'responses'];

/**
 * Generate the §7.2 `actions[]` array from a SwitchPolicy's gates.
 *
 * Each ENABLED gate becomes one action entry: `id` is the gate id,
 * `required_scopes` mirrors the gate's `requireScopes`, and `min_tier` (when
 * the gate sets one) is normalized to the canonical tier vocabulary
 * `email | domain | kyc | kyb`. Gates with `enabled: false` are omitted — a
 * closed gate is not an invokable action, and advertising it would over-promise.
 *
 * @param {object} [policy]   A SwitchPolicy ({ gates: { [id]: { enabled, requireScopes, minTier, ... } } }).
 * @param {object} [opts]
 * @param {object} [opts.details]  Per-action advisory fields keyed by gate id:
 *                                 { description, method, path, auth, request, responses }.
 * @returns {object[]} the §7.2 `actions[]` array.
 */
export function buildActionsManifest(policy = {}, { details = {} } = {}) {
  const gates = (policy && policy.gates) || {};
  const actions = [];
  for (const [id, gate] of Object.entries(gates)) {
    if (!gate || gate.enabled === false) continue;
    const entry = { id, required_scopes: [...(gate.requireScopes || [])] };
    if (gate.minTier) entry.min_tier = canonicalTier(gate.minTier);
    const extra = details[id] || {};
    for (const k of ADVISORY_FIELDS) {
      if (extra[k] !== undefined) entry[k] = extra[k];
    }
    actions.push(entry);
  }
  return actions;
}

/**
 * Generate a complete §7 `/.well-known/axis-access` document from a
 * SwitchPolicy, including the §7.2 `actions[]` manifest.
 *
 * Site-level fields are derived from the same enforced policy so they stay
 * true as defaults (§7.2 precedence: per-action entries supersede them for the
 * actions listed; the site level covers anything else):
 *  - `minimum_verification_level` — the LOWEST tier any enabled action
 *    accepts (an action without `min_tier` accepts any registered operator,
 *    i.e. `email`), since the site level is "lowest tier accepted".
 *  - `required_scopes` — the union of the enabled gates' required scopes.
 *  - `allow_unverified` — `false`: a SwitchAuthorizer always denies a request
 *    with no AIT. Override only if you accept anonymous traffic outside the gate.
 *  - `registration_url` — the policy's `registrationUrl` (also the source of
 *    the §7.1 `verify_url` refusal field, so the funnel is one config value).
 *
 * The policy's enforced operator allow/block lists are deliberately NOT
 * republished (§7 allows them absent; publishing a live blocklist is an
 * information leak, not a schema obligation).
 *
 * @param {object} [policy]  A SwitchPolicy ({ audience, registrationUrl, gates, ... }).
 * @param {object} [opts]
 * @param {string} [opts.axisVersion]        Defaults to '0.3'.
 * @param {string} [opts.platformId]         Optional human-oriented label (§7).
 * @param {string} [opts.proofOfPossession]  'required' | 'bearer_allowed' (§7, optional).
 * @param {object} [opts.details]            Per-action advisory fields (see buildActionsManifest).
 * @param {boolean} [opts.allowUnverified]   Defaults to false.
 * @param {string} [opts.updatedAt]          ISO timestamp for the document (optional).
 * @returns {object} the `/.well-known/axis-access` response document.
 */
export function buildAccessDocument(policy = {}, opts = {}) {
  const {
    axisVersion = '0.3',
    platformId,
    proofOfPossession,
    details = {},
    allowUnverified = false,
    updatedAt,
  } = opts;

  const actions = buildActionsManifest(policy, { details });

  const doc = { axis_version: axisVersion };
  if (platformId) doc.platform_id = platformId;
  if (policy.audience) doc.audience = policy.audience;
  if (proofOfPossession) doc.proof_of_possession = proofOfPossession;

  const accessPolicy = {
    minimum_verification_level: siteMinimumTier(actions),
    required_scopes: [...new Set(actions.flatMap((a) => a.required_scopes))],
    allow_unverified: allowUnverified,
  };
  if (policy.registrationUrl) accessPolicy.registration_url = policy.registrationUrl;
  doc.access_policy = accessPolicy;

  if (actions.length) doc.actions = actions;
  if (updatedAt) doc.updated_at = updatedAt;
  return doc;
}

/**
 * The lowest tier any listed action accepts. An action with no `min_tier`
 * accepts any registered operator — the floor of the ladder ('email').
 */
function siteMinimumTier(actions) {
  let min = null;
  for (const a of actions) {
    const t = canonicalTier(a.min_tier) || 'email';
    if (min === null || (TIER_RANK[t] || 0) < (TIER_RANK[min] || 0)) min = t;
  }
  return min || 'email';
}
