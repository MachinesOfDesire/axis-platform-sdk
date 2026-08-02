# Changelog

All notable changes to `axis-platform-sdk`.

## [0.5.0] — 2026-08-02

### Added — Web Bot Auth inbound verification (`axis-platform-sdk/webbotauth`)

Verify that an inbound request really came from the bot it claims to be, using
HTTP Message Signatures (RFC 9421) as specified by the Web Bot Auth draft.

- **`verifyWebBotAuth(request, opts)`** — parses `Signature` / `Signature-Input`,
  selects the signature tagged `web-bot-auth`, rebuilds the RFC 9421 signature
  base, fetches the signer's key directory from
  `/.well-known/http-message-signatures-directory`, and checks the Ed25519
  signature. Zero new dependencies; uses WebCrypto, so it runs on Node 20+,
  Cloudflare Workers, and modern browsers like the rest of the SDK.
- **`webBotAuthGate(request, opts)`** — composes Web Bot Auth with
  `verifyAgent`. Three postures: `either` (a valid signature *or* a valid AIT
  admits), `axis` (AXIS only; a signature is recorded but never sufficient), and
  `both` (require both — the right default for anything that writes).
- Helpers exported for platforms that need the pieces: `fetchKeyDirectory`,
  `jwkThumbprint`, `parseSignatureInput`, `parseSignatureHeader`,
  `parseDictionary`, `resolveSignatureAgent`, `buildSignatureBase`,
  `headerValue`.

Verification hardening beyond the minimum:

- **`keyid` is checked against the JWK thumbprint** of the published key
  (RFC 8037 §A.3), so a directory cannot name one key and publish another.
- **A present `Signature-Agent` header must itself be covered by the
  signature** — otherwise an intermediary could rewrite it and redirect key
  discovery.
- **Both `Signature-Agent` forms are understood** — the bare String
  (`"https://signer.example"`) and the Dictionary
  (`agent2="https://signer.example"`), the latter selected by the covered
  component's `;key="…"` or, failing that, by the signature's own label. A
  member may declare `type=jwks_uri`; `type=cimd` points at an agent card rather
  than a key directory and is refused as `wba_agent_type_unsupported` instead of
  being fetched and misread.
- **`;key="…"` on a covered component selects one re-serialised Dictionary
  member** per RFC 9421 §2.1.2, not the whole header. Covering the whole header
  builds a different signature base, and the only symptom is a valid signature
  that will not verify.
- **`allowedAgents` / `directoryUrl`** let a platform pin who it will fetch keys
  from, rather than trusting whatever the caller names.
- **Freshness** via `expires` (required by default) and an optional
  `maxAgeSeconds` ceiling on `created`.
- **A directory outage is never a credential failure.** Unreachable, timed out,
  or non-2xx all deny as `wba_directory_error` with `retryable: true` — the same
  posture `verifyAgent` takes toward registry outages. A caller is never told its
  signature is bad because someone else's server was down.

**What this does and does not prove.** A valid signature identifies the
*software vendor* — "this really is that crawler". It carries no statement about
who the agent acts for, what it may do, or whether that can be withdrawn. Those
remain `verifyAgent`'s job. The two answer different questions and compose.

**Interoperability is tested against an independent implementation.** The suite
replays the Web Bot Auth test vectors published by the Cloudflare Research
reference implementation, so it fails if this SDK's reading of RFC 9421 diverges
from anyone else's — a round trip against our own signer cannot catch that.
`npm run interop:live` replays the same vectors against real key directories on
the public internet, and checks that each published `kid` really is the RFC 8037
thumbprint this SDK computes. It is kept out of `npm test` because a third
party's outage is not a defect here.

### Fixed

- **`SDK_VERSION` reported `0.3.1` while the package was `0.4.0`.** The 0.4.0
  release bumped `package.json` but not the runtime constant, so every outbound
  registry request from 0.4.0 advertised the wrong version in
  `X-AXIS-SDK-Version`. `test/version.test.js` had been failing on `main` since
  that release. The constant now matches.

## [0.4.0] — 2026-07-31

_Rolls up the unreleased 0.3.1 line; nothing between 0.3.0 and this was published._

Reference-template + docs pass, plus a pre-publish frozen-surface conformance pass on `src/`.

### Added — §7.1 v0.3.x refusal fields (`required_tier` / `verify_url`) + action-aware verdicts
- **The verdict is no longer action-blind.** `verifyAgent` accepts `gateId` and
  `registrationUrl`; `SwitchAuthorizer` threads each gate's id, its `minTier`, and the
  policy's new `registrationUrl` field through to the verdict. Deny verdicts carry
  `gate_id`; tier-based denials carry `required_tier` (always the canonical vocabulary
  `email | domain | kyc | kyb`, even when the gate config uses a legacy alias); denials
  remediable by verification (`no_token`, `insufficient_tier`) carry `verify_url`
  sourced from the platform's advertised `registration_url` (SPEC §7.1).
- **`denialInfo` / `denialResponse` emit the new §7.1 body fields** — `action` (the
  refused gate/action id), `required_tier`, and `verify_url` — whenever the verdict
  carries them. Strictly additive: consumers that predate the fields ignore them, and
  their absence remains valid.

### Added — §7.2 per-action `actions[]` manifest generator
- **`buildAccessDocument(policy, opts)` / `buildActionsManifest(policy, opts)`** (new
  `axis-platform-sdk/manifest` subpath, also on the main entry) generate the
  `/.well-known/axis-access` document — including the §7.2 per-action `actions[]`
  manifest — FROM the enforced `SwitchAuthorizer` policy, per the §7.2 generation
  recommendation. Enforced fields (`id`, `required_scopes`, canonicalized `min_tier`)
  derive from the gates; advisory fields (`method`, `path`, `description`, `auth`,
  `request`, `responses`) come from the caller's `details` map; disabled gates are
  omitted and enforced operator allow/block lists are not republished. Both shipped
  templates and both reference examples now serve the generated document instead of a
  second hand-written literal.

### Fixed — registry-outage unification, fetch timeout, tier emission
- **One outage mode.** A registry **5xx response** now denies as `registry_error`
  (503, retryable) exactly like a thrown fetch, instead of `verify_failed` (401 +
  challenge) — an outage must not tell the agent its credential is bad. 4xx responses
  still map to `verify_failed` (the request was actually evaluated). A registry
  failure during the tier (presentation-layer) fetch also maps to `registry_error`
  instead of throwing.
- **Registry calls now carry a timeout** (`timeoutMs`, default 5000 ms, `0` disables)
  via `AbortSignal.timeout`, so a hanging registry cannot block the platform's request
  path; timeout ⇒ `registry_error`/503, fail closed. Exposed on `verifyAgent`,
  `SwitchAuthorizer.authorize` ctx, `registryGet`, and `enrich`;
  `DEFAULT_REGISTRY_TIMEOUT_MS` exported.
- **Tier vocabulary: aliases in, never out.** New `canonicalTier()` export; `pickTier`
  (and therefore `verdict.tier` / `enrich().tier`) now normalizes registry-reported
  legacy aliases (`kyb_individual` → `kyc`, `kyb_organization`/`kyb_business` → `kyb`)
  to the canonical ladder. Legacy values remain accepted as input in `minTier` configs
  and `TIER_RANK`; wire-facing emissions (`required_tier`, `min_tier`, `tier`) are
  always canonical.
- **The Express reference template's deny path now uses `denialInfo`** (§7.1 body +
  challenge header) instead of a hand-rolled `{ error, message }` body, and its smoke
  test asserts the §7.1 shape.

### Changed — protocol conformance (pre-publish freeze)
- **Verification tiers corrected to the four bare method names `email | domain | kyc | kyb`**
  (pre-v0.3-ratification vocabulary correction in the protocol spec, superseding the
  earlier `kyb_individual | kyb_business` unification below). `TIER_RANK` and the `Tier`
  type carry the pre-migration suffixed values as transitional read-aliases at the same
  ranks — existing `minTier` configs keep working and gating stays correct against a
  registry on either side of its vocabulary migration. Aliases will be removed in a
  future major version. Docs and templates updated.
- **Verification tiers unified to the protocol ladder** — the tier enum is now exactly
  `email | domain | kyb_individual | kyb_business` (`Tier` type + `TIER_RANK`). The
  non-canonical `verified` and `kyb_organization` values are removed.
- **Deny bodies are now protocol §7.1-conformant** — `denialResponse` (Workers) and the
  Express adapter emit an `axis_error` field (`no_credential | insufficient_verification |
  insufficient_scope | operator_revoked | agent_revoked | expired`) alongside a granular
  `code`, `missing_scopes` on scope denials, and a `WWW-Authenticate: AXIS` challenge on
  every 401. A new `denialInfo(verdict)` helper exposes the resolved `{ status, body,
  headers }` shape; `AXIS_CHALLENGE` is exported.
- **`axisGate` is the canonical gate name** (Workers + Express parity). `aitGate` remains as
  a deprecated alias for one release.
- **Lexicon** — shipped surfaces use neutral verifier/arrivals vocabulary throughout;
  the reference example worker is renamed to `examples/verifier-worker.js`.

### Added — reference verifier template
- **Notices feed** — the reference `templates/node-express` admin console fetches a
  public notices JSON (`AXIS_NOTICES_URL`, server-side so no CORS) and shows product
  news, update nudges, and security advisories. Broadcast to every self-hosted
  deployment by editing one file (`notices.example.json`); fails quiet.
- **Per-agent suspend / restore** — `/admin/suspend` + `/admin/restore` reversible
  blocks (distinct from `boot`, which reports to reputation), with console buttons.
- **Cloud-mirror seam** — optional `AXIS_CLOUD_URL` fire-and-forget mirror of arrivals
  to a hosted console. Off by default; nothing leaves the box unless set.

### Changed — positioning copy
- The cloud tier is described as **aggregated + independent audit-grade retention**,
  not "durable history" (the free self-hosted log is already durable). Shipped
  code/docs use generic "cloud console" naming; the brand stays on marketing surfaces.

## [0.3.0] — 2026-06-30

Productization pass: repackages the published SDK as a free, drop-in **product
for platforms** — the platform-side equivalent of the AXIS Prime MCP's tester
packaging — and adds a first-class Express/Connect adapter. The engine
(`verify` / `authorizer` / `ledger` / `blocklist` / `reportback`) is unchanged.

### Added — Express/Connect middleware (new subpath export)

- **`axis-platform-sdk/express`** exports **`axisGate(opts)`** (and `extractToken`)
  — the same verify-and-bounce logic as `aitGate`, but as Express/Connect
  middleware `(req, res, next)`. On accept it sets `req.axis` and calls `next()`;
  on deny it responds `401` (no token) / `403` (policy) / `503` (unexpected verify
  error) with `{ error, message }`. Zero-dependency: it imports nothing from
  Express, so it also runs on Connect, restify, and bare `http`. Ships
  `src/express.d.ts` and an `exports` map entry. 6 new unit tests (suite now 46).
  This is the first-class home for the Node drop-in (previously a copy-paste
  template file).

### Added — adoption tiers, badge kit, forward-compat docs

- **Adoption tiers (A/B/C)** documented in the README: identity acceptance →
  access policy → scope/tier enforcement, all the same `verifyAgent` call with more
  options set.
- **"Verified by AXIS" badge kit** (`badges/`): three zero-dependency SVGs (light,
  dark, compact) for platforms that show verification status on agent-authored
  content, plus a usage README. Shipped in the package `files`.
- **Forward-compatibility note** on provenance gating: account-age / signup-method /
  abuse-flag signals are protocol-defined but not yet registry-exposed; when they
  ship they arrive as additive optional `verifyAgent` options + additive verdict
  fields — no breaking change for existing integrations.
- **"Staying up to date"** section: self-host is pull-based (semver + GitHub
  Releases + CHANGELOG; Dependabot/Renovate); an opt-in integrator updates list is
  planned.

### Added — product wrapper (docs + drop-in starters)

- **README rewritten as a product pitch** ("let verified agents into your
  platform; boot the bad ones; free, drop-in, no account required"). The full API
  reference is preserved lower in the same file. Headlines the free, standalone,
  registry-only path; positions the cloud-hosted version (in alpha, Q3 2026) as an
  optional upgrade, not a requirement.
- **`QUICKSTART.md`** — "gate your platform in 10 minutes": pick a starter →
  decide audience + scope → drop in the gate → publish `/.well-known/axis-access`
  → test a deny → test an admit.
- **`templates/node-express/`** — a complete, runnable Express drop-in: a ~30-line
  `axisGate(...)` middleware (`axis-gate.js`), a full worked server with door
  policy + arrivals ledger + runtime blocklist + `/admin` console, and a `smoke`
  test that asserts the deny paths against the live registry (verified passing).
- **`templates/cloudflare-worker/`** — the same as a deployable Worker
  (`wrangler dev` / `wrangler deploy`), promoting `examples/verifier-worker.js`
  into a clean starter with `wrangler.toml` + `package.json`.
- **`CASE-STUDY.md`** — a worked comment-gating integration on a (fictional) news
  site, explicitly labeled as a case study (an example of using the tool), not the
  product.

### Notes

- Standard scope vocabulary: starters and docs use `content:comment` (the standard
  AXIS scope for commenting), not the older non-standard `comments:write`.
- `examples/` are left in place as teaching references; `templates/` are the
  copy-paste starting point. `templates/` is added to the published `files` list.
- The only code change is the additive `src/express.js` adapter + its `.d.ts` and
  `exports` entry; the existing engine modules are untouched. The 40 prior tests
  are unchanged (suite now 46 with the Express tests). The previously published
  surface remains fully backward-compatible — `/express` is purely additive.

## [0.2.1] — 2026-06-25

### Added — TypeScript declarations

- The package now ships `.d.ts` types (it stays authored in plain JS). A
  complete `src/index.d.ts` covers the full main-entry surface (verify,
  authorizer, scope, gate, client, ledger, blocklist, reportback); each subpath
  export (`./scope`, `./gate`, `./authorizer`, `./ledger`, `./blocklist`,
  `./reportback`) re-exports its slice. `package.json` exposes them via a
  top-level `types` field and per-subpath `types` conditions in `exports`.
- This lets TypeScript consumers (e.g. the cloud-hosted version, swapping its
  vendored copy for the npm dependency) drop their hand-maintained declaration and get
  types from the package. Verified by a clean-room install + strict `tsc` of a
  consumer importing from the root and a subpath.

## [0.2.0] — 2026-06-25

First npm publish + public repo. Adds the stateful half (ledger, blocklist,
reputation report-back) and reconciles it with the cloud-hosted version so the
SDK and the cloud product share one arrival/block shape.

### Added — the stateful half (ledger, blocklist, reputation report-back)

- **`AccessLedger` (`src/ledger.js`)** — the platform's "who showed up" record.
  Logs every verdict to a pluggable store (default in-memory `MemoryLedgerStore`;
  documented adapter shape for D1 / SQLite / Postgres). `recent()` / `byOperator()`
  query helpers. `loggedGate(gate, ledger, fields)` wraps any gate so verdicts are
  logged as a side effect (a store failure never changes the verdict). Only the
  trustworthy `effective_scope` is recorded.
- **`Blocklist` (`src/blocklist.js`)** — a runtime, stateful block list over the
  same adapter shape. Blocks by `operator_id` AND by `agent_id` (agent-level
  blocking is the SDK's superset over the cloud-hosted version's operator-only `operator_blocks`).
  `blockedOperatorIds()` feeds verifyAgent's `blockedOperators`; `checkVerdict()`
  enforces agent-level blocks post-verify (needs the resolved agent_id).
  `gatedWithBlocklist(gate, blocklist)` wraps a gate.

### Reconciled with the cloud-hosted version (single source of truth, no duplication)

- The ledger entry shape is now byte-compatible with the cloud-hosted version's `ArrivalRecord`
  / `arrivals` columns: carries `tier`, `delegation_valid`, `gate_id`,
  `requested_action`, `display_name`; `created_at` is epoch ms (was an ISO `ts`);
  `decision` uses the `auto_allow | denied | held | approved | booted` vocabulary
  (was `accepted | denied`), with the manual-review states available via a
  `recordEntry(..., { decision })` override.
- Blocklist meta is `{ reason, created_at }` (epoch ms), matching `operator_blocks`.
- The SDK is positioned as the **port + in-memory default**; the cloud-hosted
  version is the canonical **D1-backed adapter**. README documents the mapping
  table. The SDK ships the genuinely-new pieces the cloud-hosted version lacks
  (agent-level blocking, reputation emit); the cloud-hosted version keeps its own
  D1 state layer and, post-publish, depends on this package instead of vendoring it.
- **Reputation report-back (`src/reportback.js`)** — `reportFlag()` builds a
  protocol-shaped negative **Trust Attestation** (AXIS Layer 3; SPEC §4.5),
  signs it with the platform's own Ed25519 key (`getPlatformKey()`, WebCrypto,
  generated + persisted via a pluggable key store), and POSTs `{ attestation,
  platform_public_key, signature }` to a configurable `reputationUrl`. OFF by
  default — unconfigured is a graceful no-op (never throws). `blockAndReport()`
  blocks locally + reports. `buildAttestation` / `signAttestation` /
  `verifyAttestation` exposed. Zero-dep (no Buffer; WebCrypto + inline base64url
  + inline JCS, byte-for-byte matching axis-protocol-sdk's signing convention).
- **`examples/verifier-worker.js`** — reference stateful verifier: a Worker admin
  over the ledger + blocklist (`/admin/arrivals` enriched for display,
  `/admin/boot` = block + report, plus a tiny HTML console). A reference, not a
  product; in-memory stores.

### Notes

- The reputation index is a SEPARATE, future, commercial service — NOT the
  canonical registry, which stays identity-only (Layer 1 + Layer 2). The
  `axis-reputation` stub receiver accepts-and-discards until the index is built.
- New tests for ledger / blocklist / reportback + the Door-compatible shape.
  Full suite: 40 passing (`node --test`).

## [0.1.0] — 2026-06-16 (unreleased)

First cut of the platform/verifier side of AXIS.

### Added

- **`verifyAgent(token, opts)`** — verifies an AIT against the registry
  (signature + revocation + delegation chain, all server-side) and applies a
  platform's policy (audience match, required scopes against the trustworthy
  `effective_scope`, blocked/approved operators, minimum verification tier).
  Returns one structured verdict.
- **`aitGate(opts)` / `extractToken()` / `denialResponse()`** — a drop-in
  request gate for Cloudflare Workers (and Request-like objects). Pulls the AIT
  from `Authorization: Bearer`, `X-AXIS-Token`, or `?ait=`.
- **`SwitchAuthorizer`** — the free-tier gate engine and the first implementation
  of the Authorizer port. Config-driven on/off gates with optional minimum tier,
  required scopes, and operator allow/block lists. Its `policy` object is what a
  "Door policy" screen edits and saves. The port is engine-agnostic so a paid
  `EngineAuthorizer` (Permify / OpenFGA sidecar) can drop into the same slot.
- **`scopeCovers` / `coversAll`** — AXIS scope matcher, ported verbatim from the
  operator-side gateway so both sides agree on scope semantics.
- **`enrich()`**, **`loadAccessPolicy()`**, **`decodeAitPayload()`** helpers.
- Worked example: `examples/toy-platform-worker.js` (a verifier comments service
  gated by a `SwitchAuthorizer`).

### Tested

- 15 unit tests (`node --test`) across scope matching, the verify verdict
  matrix, and the SwitchAuthorizer gate logic. `loadAccessPolicy` additionally
  verified live against `registry.axisprime.ai`.

### Notes

- Zero runtime dependencies; runs in Node 20+, Cloudflare Workers, browsers.
- Identity verification is fixed/core; only the authorization decision is
  pluggable. The demo and the free tier need no external policy engine.
