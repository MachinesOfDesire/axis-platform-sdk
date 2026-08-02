/**
 * axis-platform-sdk — the platform/verifier side of AXIS.
 *
 * When an AXIS agent shows up at your platform and wants to act, verify its
 * identity + delegation + scope and decide: accept, scope, or boot.
 *
 * The whole point: the registry already does the cryptography (signature,
 * revocation, delegation chain walk) server-side. This SDK packages the
 * verdict + policy layer so a platform integrates in a few lines instead of
 * hand-rolling it.
 */
export { verifyAgent } from './verify.js';
export { SwitchAuthorizer } from './authorizer.js';
export { aitGate, axisGate, extractToken, denialResponse, denialInfo, AXIS_CHALLENGE } from './gate.js';
export { scopeCovers, coversAll } from './scope.js';
export { enrich, loadAccessPolicy, registryGet, pickTier, canonicalTier, TIER_RANK, DEFAULT_REGISTRY, DEFAULT_REGISTRY_TIMEOUT_MS } from './client.js';
export { buildActionsManifest, buildAccessDocument } from './manifest.js';
export { decodeAitPayload } from './decode.js';

// --- Web Bot Auth (inbound HTTP Message Signature verification) ---
// Answers "is this really that bot?"; verifyAgent answers "may this party act?".
// The two compose — see webBotAuthGate.
export {
  verifyWebBotAuth,
  webBotAuthGate,
  fetchKeyDirectory,
  jwkThumbprint,
  parseSignatureInput,
  parseSignatureHeader,
  parseDictionary,
  resolveSignatureAgent,
  buildSignatureBase,
  headerValue,
  DIRECTORY_PATH,
  WEB_BOT_AUTH_TAG,
  SUPPORTED_ALG,
  DEFAULT_SKEW_SECONDS,
  DEFAULT_DIRECTORY_TIMEOUT_MS,
} from './webbotauth.js';

// --- Stateful platform store (the "who showed up / who's blocked" half) ---
export { AccessLedger, MemoryLedgerStore, loggedGate, recordEntry } from './ledger.js';
export { Blocklist, MemoryBlocklistStore, gatedWithBlocklist } from './blocklist.js';
export {
  reportFlag,
  blockAndReport,
  getPlatformKey,
  buildAttestation,
  signAttestation,
  verifyAttestation,
  MemoryKeyStore,
  DEFAULT_REPUTATION_URL,
} from './reportback.js';
