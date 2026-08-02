// Type declarations for axis-platform-sdk (the package is authored in plain JS).
// Covers the full main-entry surface. Subpath entry points (./scope, ./gate,
// ./authorizer, ./ledger, ./blocklist, ./reportback) re-export their slice of
// this declaration. Keep in sync with src/*.js.

// Canonical ladder — the only values wire-facing surfaces (§7.1 `required_tier`,
// §7.2 `min_tier`) ever carry.
export type CanonicalTier = 'email' | 'domain' | 'kyc' | 'kyb';

// Canonical ladder + transitional read-aliases for the pre-migration registry
// vocabulary; the aliases will be removed in a future major.
export type Tier =
  | CanonicalTier
  | 'kyb_individual'
  | 'kyb_organization'
  | 'kyb_business';

// --- verify -----------------------------------------------------------------

/** The single structured verdict verifyAgent / SwitchAuthorizer.authorize return. */
export interface Verdict {
  accepted: boolean;
  code?: string;
  reason?: string;
  agent_id?: string;
  operator_id?: string;
  effective_scope?: string[];
  delegation_valid?: boolean;
  tier?: Tier | null;
  expires_at?: number | null;
  /** present on an insufficient_scope denial */
  missing?: string[];
  /** the gate/action id the verdict was produced for (when the gate supplied one) */
  gate_id?: string;
  /** §7.1: on a tier-based denial, the canonical target tier for the refused action */
  required_tier?: CanonicalTier;
  /** §7.1: the platform's registration_url, on verification-remediable denials */
  verify_url?: string;
}

export interface VerifyOptions {
  audience?: string;
  requireScopes?: string[];
  minTier?: Tier;
  blockedOperators?: string[];
  approvedOperators?: string[] | null;
  /** The gate/action id this verification is for; carried onto the verdict as `gate_id`. */
  gateId?: string;
  /** The platform's §7 registration_url; emitted as §7.1 `verify_url` on remediable denials. */
  registrationUrl?: string;
  /** Registry-call timeout in ms (default 5000; 0 disables). Timeout ⇒ registry_error, fail closed. */
  timeoutMs?: number;
  registryBaseUrl?: string;
  fetchImpl?: typeof fetch;
}

export function verifyAgent(token: string, opts?: VerifyOptions): Promise<Verdict>;

// --- authorizer (the pluggable gate engine; SwitchAuthorizer = free tier) ----

export interface GateConfig {
  enabled?: boolean;
  minTier?: Tier;
  requireScopes?: string[];
  blockedOperators?: string[];
  approvedOperators?: string[] | null;
}

/** Exactly what the "Door policy" screen edits + saves (door_policy.policy_json). */
export interface SwitchPolicy {
  audience?: string;
  defaultAllow?: boolean;
  blockedOperators?: string[];
  /** The §7 registration_url; the source of the §7.1 `verify_url` refusal field. */
  registrationUrl?: string;
  gates?: Record<string, GateConfig>;
}

export interface AuthorizeContext {
  registryBaseUrl?: string;
  fetchImpl?: typeof fetch;
  /** Registry-call timeout in ms (default 5000; 0 disables). */
  timeoutMs?: number;
}

export class SwitchAuthorizer {
  constructor(policy?: SwitchPolicy);
  policy: SwitchPolicy;
  optsForGate(gateId: string): VerifyOptions;
  authorize(token: string, gateId: string, ctx?: AuthorizeContext): Promise<Verdict>;
  gate(gateId: string, opts?: AuthorizeContext): (request: Request) => Promise<Verdict>;
}

// --- scope ------------------------------------------------------------------

export function scopeCovers(granted: string, required: string): boolean;
/** Returns { ok, missing } — NOT a boolean. */
export function coversAll(granted: string[], required: string[]): { ok: boolean; missing: string[] };

// --- gate (Worker request middleware) ---------------------------------------

export function axisGate(opts: VerifyOptions): (request: Request) => Promise<Verdict>;
/** @deprecated Use {@link axisGate}. Alias retained for one release. */
export function aitGate(opts: VerifyOptions): (request: Request) => Promise<Verdict>;
export function extractToken(request: Request): string | null;
export function denialResponse(verdict: Verdict, status?: number): Response;

/** The `WWW-Authenticate: AXIS` challenge attached to every 401 deny (§7.1). */
export const AXIS_CHALLENGE: string;

/** The resolved §7.1 deny shape shared by denialResponse and the Express adapter. */
export interface DenialInfo {
  status: number;
  body: {
    error: string;
    code: string;
    layer?: string;
    reason?: string;
    axis_error?: string;
    missing_scopes?: string[];
    /** §7.1: the refused gate/action id */
    action?: string;
    /** §7.1: canonical target tier on tier-based denials */
    required_tier?: CanonicalTier;
    /** §7.1: the platform's registration_url on verification-remediable denials */
    verify_url?: string;
  };
  headers: Record<string, string>;
  challenge: boolean;
}
export function denialInfo(verdict: Verdict): DenialInfo;

// --- client (registry-call helpers) -----------------------------------------

export interface EnrichResult {
  agent_id: string;
  did?: string | null;
  display_name?: string | null;
  tier?: Tier | null;
  operator_id?: string;
  status?: string | null;
  raw?: unknown;
  [k: string]: unknown;
}
export function enrich(
  agentId: string,
  token: string | null,
  opts?: { registryBaseUrl?: string; fetchImpl?: typeof fetch; timeoutMs?: number },
): Promise<EnrichResult>;

export function registryGet(
  base: string,
  path: string,
  opts?: { headers?: Record<string, string>; fetchImpl?: typeof fetch; timeoutMs?: number },
): Promise<{ status: number; body: any }>;

/** Read an operator's verification tier from a resolved agent record. */
export function pickTier(agentBody: any): Tier | null;

/** Normalize a tier value (canonical or legacy alias) to the canonical ladder. */
export function canonicalTier(tier: string | null | undefined): CanonicalTier | null;

/** Default registry-call timeout in ms (5000). Timeout ⇒ registry_error, fail closed. */
export const DEFAULT_REGISTRY_TIMEOUT_MS: number;

/** Load a platform's published `/.well-known/axis-access` door policy. */
export function loadAccessPolicy(
  platformBaseUrl: string,
  opts?: { fetchImpl?: typeof fetch },
): Promise<SwitchPolicy & Record<string, unknown>>;

export function decodeAitPayload(token: string): Record<string, unknown> | null;
export const TIER_RANK: Record<string, number>;
export const DEFAULT_REGISTRY: string;

// --- manifest (the §7.2 actions[] well-known generator) ----------------------

/** One §7.2 `actions[]` entry. */
export interface AccessAction {
  id: string;
  required_scopes: string[];
  min_tier?: CanonicalTier;
  description?: string;
  method?: string;
  path?: string;
  auth?: { header?: string; scheme?: string } & Record<string, unknown>;
  request?: Record<string, unknown>;
  responses?: Record<string, string>;
}

/** The advisory per-action fields a caller may supply (never derived from policy). */
export type AccessActionDetails = Partial<
  Pick<AccessAction, 'description' | 'method' | 'path' | 'auth' | 'request' | 'responses'>
>;

/** The generated §7 `/.well-known/axis-access` document. */
export interface AccessDocument {
  axis_version: string;
  platform_id?: string;
  audience?: string;
  proof_of_possession?: 'required' | 'bearer_allowed';
  access_policy: {
    minimum_verification_level: CanonicalTier;
    required_scopes: string[];
    allow_unverified: boolean;
    registration_url?: string;
  };
  actions?: AccessAction[];
  updated_at?: string;
}

/** Generate the §7.2 `actions[]` array from a SwitchPolicy's enabled gates. */
export function buildActionsManifest(
  policy?: SwitchPolicy,
  opts?: { details?: Record<string, AccessActionDetails> },
): AccessAction[];

/** Generate a complete §7 `/.well-known/axis-access` document from a SwitchPolicy. */
export function buildAccessDocument(
  policy?: SwitchPolicy,
  opts?: {
    axisVersion?: string;
    platformId?: string;
    proofOfPossession?: 'required' | 'bearer_allowed';
    details?: Record<string, AccessActionDetails>;
    allowUnverified?: boolean;
    updatedAt?: string;
  },
): AccessDocument;

// --- ledger (the "who showed up" arrival record) ----------------------------

export type ArrivalDecision = 'auto_allow' | 'denied' | 'held' | 'approved' | 'booted';

/**
 * One arrival record. Byte-compatible with the cloud-hosted version's `arrivals`
 * columns / `ArrivalRecord` (minus the adapter's own id/org_id PKs).
 * `created_at` is epoch ms.
 */
export interface ArrivalEntry {
  agent_id: string | null;
  operator_id: string | null;
  created_at: number;
  tier: Tier | null;
  delegation_valid: boolean;
  effective_scope: string[];
  gate_id: string | null;
  requested_action: string | null;
  display_name: string | null;
  decision: ArrivalDecision;
  reason: string | null;
  audience: string | null;
}

/** Optional fields stamped onto an entry alongside the verdict. */
export interface RecordFields {
  audience?: string;
  gate_id?: string;
  requested_action?: string;
  display_name?: string;
  decision?: ArrivalDecision;
  created_at?: number;
}

export function recordEntry(verdict: Verdict, fields?: RecordFields): ArrivalEntry;

/** The pluggable ledger store port (the default is in-memory). */
export interface LedgerStore {
  append(entry: ArrivalEntry): Promise<void>;
  recent(opts?: { limit?: number }): Promise<ArrivalEntry[]>;
  byOperator(operatorId: string, opts?: { limit?: number }): Promise<ArrivalEntry[]>;
}

export class MemoryLedgerStore implements LedgerStore {
  constructor(opts?: { max?: number });
  append(entry: ArrivalEntry): Promise<void>;
  recent(opts?: { limit?: number }): Promise<ArrivalEntry[]>;
  byOperator(operatorId: string, opts?: { limit?: number }): Promise<ArrivalEntry[]>;
}

export class AccessLedger {
  constructor(opts?: { store?: LedgerStore });
  store: LedgerStore;
  record(verdict: Verdict, fields?: RecordFields): Promise<ArrivalEntry>;
  recent(opts?: { limit?: number }): Promise<ArrivalEntry[]>;
  byOperator(operatorId: string, opts?: { limit?: number }): Promise<ArrivalEntry[]>;
}

export function loggedGate(
  gate: (request: Request) => Promise<Verdict>,
  ledger: AccessLedger,
  fields?: RecordFields,
): (request: Request) => Promise<Verdict>;

// --- blocklist (runtime block/allow, by operator AND agent) -----------------

export type BlockKind = 'operator' | 'agent';
export interface BlockMeta { reason?: string; created_at?: number; [k: string]: unknown; }
export interface BlockEntry { id: string; meta: BlockMeta; }

/** The pluggable block-store port (the default is in-memory). */
export interface BlocklistStore {
  add(kind: BlockKind, id: string, meta?: BlockMeta): Promise<void>;
  remove(kind: BlockKind, id: string): Promise<void>;
  has(kind: BlockKind, id: string): Promise<boolean>;
  list(kind: BlockKind): Promise<BlockEntry[]>;
}

export class MemoryBlocklistStore implements BlocklistStore {
  add(kind: BlockKind, id: string, meta?: BlockMeta): Promise<void>;
  remove(kind: BlockKind, id: string): Promise<void>;
  has(kind: BlockKind, id: string): Promise<boolean>;
  list(kind: BlockKind): Promise<BlockEntry[]>;
}

export class Blocklist {
  constructor(opts?: { store?: BlocklistStore });
  store: BlocklistStore;
  blockOperator(operatorId: string, reason?: string): Promise<void>;
  blockAgent(agentId: string, reason?: string): Promise<void>;
  unblockOperator(operatorId: string): Promise<void>;
  unblockAgent(agentId: string): Promise<void>;
  isOperatorBlocked(operatorId: string): Promise<boolean>;
  isAgentBlocked(agentId: string): Promise<boolean>;
  blockedOperatorIds(): Promise<string[]>;
  listOperators(): Promise<BlockEntry[]>;
  listAgents(): Promise<BlockEntry[]>;
  verifyOpts(): Promise<{ blockedOperators: string[] }>;
  checkVerdict(verdict: Verdict): Promise<Verdict>;
}

export function gatedWithBlocklist(
  gate: (request: Request) => Promise<Verdict>,
  blocklist: Blocklist,
): (request: Request) => Promise<Verdict>;

// --- reportback (sign + emit a negative Trust Attestation) ------------------

export interface TrustAttestation {
  axis_version: string;
  type: 'TrustAttestation';
  id: string;
  issued_by: string;
  subject: string;
  issued_at: string;
  scope: string;
  statement: string;
  signature?: string;
}

export interface KeyStore {
  load(): Promise<JsonWebKey | null>;
  save(jwk: JsonWebKey): Promise<void>;
}

export class MemoryKeyStore implements KeyStore {
  load(): Promise<JsonWebKey | null>;
  save(jwk: JsonWebKey): Promise<void>;
}

export function getPlatformKey(
  opts?: { keyStore?: KeyStore },
): Promise<{ privateKey: CryptoKey; publicKeyB64: string; jwk: JsonWebKey }>;

export function buildAttestation(args: {
  platformId: string;
  agentId: string;
  category?: string;
  reason?: string;
  issuedAt?: string;
}): TrustAttestation;

export function signAttestation(attestation: TrustAttestation, privateKey: CryptoKey): Promise<TrustAttestation>;
export function verifyAttestation(attestation: TrustAttestation, publicKeyB64: string): Promise<boolean>;

export interface ReportArgs {
  platformId: string;
  agentId: string;
  operatorId?: string;
  category: string;
  reason: string;
}
export interface ReportResult {
  sent: boolean;
  status?: number;
  attestation?: TrustAttestation;
  reason?: string;
}
export interface ReportOptions {
  reputationUrl?: string | null;
  keyStore?: KeyStore;
  fetchImpl?: typeof fetch;
}

export function reportFlag(args: ReportArgs, opts?: ReportOptions): Promise<ReportResult>;
export function blockAndReport(
  blocklist: Blocklist,
  args: ReportArgs,
  opts?: ReportOptions,
): Promise<{ blocked: boolean; agent_id: string; report: ReportResult }>;

export const DEFAULT_REPUTATION_URL: string | null;

// --- Web Bot Auth (inbound HTTP Message Signature verification) ---

/** A request shape the Web Bot Auth verifier accepts: a WHATWG Request, or any
 *  object with `method`, an absolute `url`, and `headers`. */
export interface SignedRequestLike {
  method?: string;
  url: string;
  headers: Headers | Map<string, string> | Record<string, string | string[]>;
}

/** Verdict returned by verifyWebBotAuth. `accepted: true` means the request
 *  really came from the holder of the key published at `signature_agent`. It
 *  says nothing about what that party is allowed to do — that is verifyAgent. */
export interface WebBotAuthVerdict {
  accepted: boolean;
  reason?: string;
  /** wba_absent | wba_malformed | wba_no_tagged_signature | wba_unsupported_alg
   *  | wba_expired | wba_not_yet_valid | wba_agent_missing | wba_agent_unsigned
   *  | wba_agent_not_allowed | wba_covered_component_missing | wba_directory_error
   *  | wba_key_not_found | wba_unsupported_key | wba_keyid_mismatch
   *  | wba_agent_type_unsupported | wba_verify_error | wba_bad_signature */
  code?: string;
  label?: string;
  keyid?: string | null;
  alg?: string | null;
  created?: number | null;
  expires?: number | null;
  signature_agent?: string | null;
  /** How the signer said its keys are published: `directory` (the well-known
   *  path), `jwks_uri`, or `cimd`. Only the first two are verified. */
  signature_agent_type?: string | null;
  /** True for infrastructure failures (directory unreachable, crypto error).
   *  Never means the caller's signature was bad. */
  retryable?: boolean;
}

export interface WebBotAuthOptions {
  allowedAgents?: string[] | null;
  directoryUrl?: string | null;
  skewSeconds?: number;
  maxAgeSeconds?: number | null;
  requireExpires?: boolean;
  now?: number;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  cache?: { get(url: string): any; set(url: string, keys: object[]): any } | null;
}

export interface WebBotAuthGateOptions {
  /** 'either' (default) — a valid signature OR a valid AIT admits.
   *  'axis'  — AXIS only; the signature is recorded but never sufficient.
   *  'both'  — require both. The right default for anything that writes. */
  mode?: 'either' | 'axis' | 'both';
  verifyAxis?: ((request: SignedRequestLike) => Promise<Verdict>) | null;
  webBotAuth?: WebBotAuthOptions;
}

export interface WebBotAuthGateVerdict extends Verdict {
  web_bot_auth: WebBotAuthVerdict;
  axis: Verdict | null;
}

export function verifyWebBotAuth(
  request: SignedRequestLike,
  opts?: WebBotAuthOptions,
): Promise<WebBotAuthVerdict>;

export function webBotAuthGate(
  request: SignedRequestLike,
  opts?: WebBotAuthGateOptions,
): Promise<WebBotAuthGateVerdict>;

export function fetchKeyDirectory(
  origin: string,
  opts?: { fetchImpl?: typeof fetch; timeoutMs?: number; cache?: object | null },
): Promise<{ ok: true; keys: object[]; cached?: boolean } | { ok: false; error: string }>;

export function jwkThumbprint(jwk: { crv: string; kty: string; x: string }): Promise<string>;
export function parseSignatureInput(header: string): Array<{
  label: string;
  raw: string;
  components: string[];
  params: Record<string, string | number | boolean>;
}>;
export function parseSignatureHeader(header: string): Map<string, Uint8Array>;
/** Parse a structured-field Dictionary whose members are bare items with
 *  optional parameters — the shape `Signature-Agent` uses. */
export function parseDictionary(header: string): Map<
  string,
  { item: { v: string | number | boolean; t: string }; params: Array<[string, { v: any; t: string }]> }
>;
/** Resolve a `Signature-Agent` header to the URI its keys are published at.
 *  Handles both the bare-String and Dictionary forms; in the Dictionary form
 *  the member is named by the covered component's `;key="…"`, or failing that
 *  by the signature's own label. `type` is `directory` unless stated. */
export function resolveSignatureAgent(
  header: string,
  entry: { label: string; components: string[] },
): { uri: string; type: string } | null;
export function buildSignatureBase(
  components: string[],
  signatureParamsRaw: string,
  req: { method?: string; url: URL; headers: any },
): { ok: true; base: string } | { ok: false; missing: string };
export function headerValue(headers: any, name: string): string | null;

export const DIRECTORY_PATH: string;
export const WEB_BOT_AUTH_TAG: string;
export const SUPPORTED_ALG: string;
export const DEFAULT_SKEW_SECONDS: number;
export const DEFAULT_DIRECTORY_TIMEOUT_MS: number;
