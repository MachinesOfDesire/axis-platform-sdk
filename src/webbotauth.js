/**
 * Web Bot Auth — inbound verification.
 *
 * Web Bot Auth is an IETF-draft standard for proving *which bot* is making an
 * HTTP request: the caller signs the request with an Ed25519 key using HTTP
 * Message Signatures (RFC 9421) and names its key directory in a
 * `Signature-Agent` header. The verifier fetches that directory, matches the
 * signature's `keyid` to a published JWK, and checks the signature.
 *
 * WHY THIS LIVES IN A PLATFORM SDK
 *
 * Edge providers verify this at their own front door, which only helps sites
 * behind that edge. Everyone else has no verification story at all. This module
 * is that story: one function, no runtime dependencies, runs anywhere the rest
 * of the SDK runs.
 *
 * WHAT IT PROVES — AND WHAT IT DOES NOT
 *
 * A valid signature proves the request came from someone holding the private
 * key published at the `Signature-Agent` origin. That is a *software vendor*
 * identity: "this really is that crawler."
 *
 * It says nothing about WHO the agent is acting for, WHAT it may do, or whether
 * that permission can be withdrawn. Those are `verifyAgent()`'s job. The two
 * compose and answer different questions:
 *
 *   verifyWebBotAuth() → is this really who it claims to be?
 *   verifyAgent()      → may this party do this thing, and can I revoke it?
 *
 * Neither substitutes for the other. A platform can require one, the other, or
 * both; see `webBotAuthGate()` for the common "accept either" shape.
 *
 * OUTAGE POSTURE — matches verify.js
 *
 * A key directory being unreachable is NOT a rejection of the caller. Any
 * infrastructure failure — unreachable, timed out, non-2xx — denies as
 * `wba_directory_error` (retryable), never as a signature failure. The caller is
 * never told its signature is bad because someone else's server was down.
 *
 * SCOPE OF THE PARSER
 *
 * The structured-field parsing here covers the shapes Web Bot Auth actually
 * uses (a dictionary of inner lists with parameters, and a dictionary of byte
 * sequences). It is deliberately not a general RFC 8941 implementation; inputs
 * outside that subset are refused as malformed rather than guessed at.
 */

/** Well-known path where a signing agent publishes its keys (JWKS). */
export const DIRECTORY_PATH = '/.well-known/http-message-signatures-directory';

/** The signature parameter tag that marks a signature as Web Bot Auth. */
export const WEB_BOT_AUTH_TAG = 'web-bot-auth';

/**
 * The one signature algorithm this module verifies.
 *
 * Web Bot Auth inherits the IANA HTTP Message Signature algorithm registry, so
 * the drafts permit more than this — the reference implementation ships
 * `rsa-pss-sha512` vectors tagged `web-bot-auth`. Ed25519 is nevertheless what
 * production signers publish (both live directories surveyed publish OKP keys
 * only), and narrowing to it keeps this module dependency-free on WebCrypto.
 * Anything else is refused as `wba_unsupported_alg` rather than ignored.
 */
export const SUPPORTED_ALG = 'ed25519';

/** Default tolerance for clock skew between signer and verifier, in seconds. */
export const DEFAULT_SKEW_SECONDS = 60;

/** Default directory-fetch timeout, in ms. Mirrors the registry client. */
export const DEFAULT_DIRECTORY_TIMEOUT_MS = 5000;

const accept = (extra) => ({ accepted: true, ...extra });
const deny = (reason, code, extra = {}) => ({ accepted: false, reason, code, ...extra });

// ---------------------------------------------------------------------------
// Structured-field parsing (the Web Bot Auth subset of RFC 8941)
// ---------------------------------------------------------------------------

/**
 * Split a structured-field string on a delimiter, ignoring delimiters that sit
 * inside a quoted string, a parenthesised inner list, or a `:byte-sequence:`.
 * @param {string} s
 * @param {string} delim single character
 * @returns {string[]}
 */
function splitTopLevel(s, delim) {
  const out = [];
  let buf = '';
  let inQuotes = false;
  let inBytes = false;
  let depth = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inQuotes) {
      buf += c;
      if (c === '\\') { if (i + 1 < s.length) { buf += s[++i]; } continue; }
      if (c === '"') inQuotes = false;
      continue;
    }
    if (inBytes) { buf += c; if (c === ':') inBytes = false; continue; }
    if (c === '"') { inQuotes = true; buf += c; continue; }
    if (c === ':' && depth === 0 && delim !== ':') { inBytes = true; buf += c; continue; }
    if (c === '(') { depth++; buf += c; continue; }
    if (c === ')') { depth--; buf += c; continue; }
    if (c === delim && depth === 0) { out.push(buf); buf = ''; continue; }
    buf += c;
  }
  out.push(buf);
  return out.map((x) => x.trim()).filter((x) => x.length > 0);
}

/**
 * Parse a bare item, keeping its type. RFC 9421 §2.1.2 requires re-serialising
 * a selected dictionary member, and a serialiser has to know whether `x` was a
 * quoted string or a bare token — a distinction the parsed value alone loses.
 *
 * @param {string} raw
 * @returns {{v: string|number|boolean, t: 's'|'k'|'i'|'b'}}
 */
function parseTypedItem(raw) {
  const v = raw.trim();
  if (v.startsWith('"')) {
    // Quoted string; unescape \" and \\ per RFC 8941 §3.3.3.
    let out = '';
    for (let i = 1; i < v.length; i++) {
      const c = v[i];
      if (c === '\\') { i++; out += v[i]; continue; }
      if (c === '"') break;
      out += c;
    }
    return { v: out, t: 's' };
  }
  if (/^-?\d+$/.test(v)) return { v: Number(v), t: 'i' };
  if (v === '?1') return { v: true, t: 'b' };
  if (v === '?0') return { v: false, t: 'b' };
  return { v, t: 'k' };
}

/**
 * Parse a bare item: quoted string, integer, or token.
 * @param {string} raw
 * @returns {string|number|boolean}
 */
function parseBareItem(raw) {
  return parseTypedItem(raw).v;
}

/** Serialise one typed item back to RFC 8941 form. */
function serializeTypedItem({ v, t }) {
  if (t === 's') return `"${String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  if (t === 'b') return v ? '?1' : '?0';
  return String(v);
}

/**
 * Parse `;a=1;b="x"` parameter tails, keeping item types.
 * @param {string} raw
 * @returns {Array<[string, {v: any, t: string}]>}
 */
function parseTypedParams(raw) {
  const out = [];
  for (const part of splitTopLevel(raw, ';')) {
    const eq = part.indexOf('=');
    if (eq === -1) { out.push([part.trim(), { v: true, t: 'b' }]); continue; }
    out.push([part.slice(0, eq).trim(), parseTypedItem(part.slice(eq + 1))]);
  }
  return out;
}

/**
 * Parse `;a=1;b="x"` parameter tails.
 * @param {string} raw
 * @returns {Record<string, string|number|boolean>}
 */
function parseParams(raw) {
  const params = {};
  for (const [k, item] of parseTypedParams(raw)) params[k] = item.v;
  return params;
}

/**
 * Parse a structured-field Dictionary whose members are bare items with
 * optional parameters — the shape `Signature-Agent` uses.
 *
 * @param {string} header
 * @returns {Map<string, {item: {v: any, t: string}, params: Array<[string, any]>}>}
 */
export function parseDictionary(header) {
  const out = new Map();
  for (const entry of splitTopLevel(String(header), ',')) {
    const eq = entry.indexOf('=');
    if (eq === -1) { out.set(entry.trim(), { item: { v: true, t: 'b' }, params: [] }); continue; }
    const key = entry.slice(0, eq).trim();
    const rest = entry.slice(eq + 1).trim();
    // Split the member value from its own `;param` tail at the top level.
    const parts = splitTopLevel(rest, ';');
    if (!parts.length) continue;
    out.set(key, { item: parseTypedItem(parts[0]), params: parseTypedParams(parts.slice(1).join(';')) });
  }
  return out;
}

/** Serialise a parsed dictionary member per RFC 8941, for the signature base. */
function serializeMember({ item, params }) {
  let s = serializeTypedItem(item);
  for (const [k, p] of params) s += p.t === 'b' && p.v === true ? `;${k}` : `;${k}=${serializeTypedItem(p)}`;
  return s;
}

/**
 * Parse a `Signature-Input` header.
 *
 * Each entry is `label=("component" ...);param=value…`. The raw text of the
 * value is preserved verbatim — it becomes the `@signature-params` line of the
 * signature base, and re-serialising it ourselves would risk a canonicalisation
 * mismatch that fails valid signatures.
 *
 * @param {string} header
 * @returns {Array<{label: string, raw: string, components: string[], params: Record<string, any>}>}
 */
export function parseSignatureInput(header) {
  const entries = [];
  for (const entry of splitTopLevel(String(header), ',')) {
    const eq = entry.indexOf('=');
    if (eq === -1) continue;
    const label = entry.slice(0, eq).trim();
    const raw = entry.slice(eq + 1).trim();
    if (!raw.startsWith('(')) continue;
    const close = raw.indexOf(')');
    if (close === -1) continue;
    const inner = raw.slice(1, close).trim();
    const components = inner.length ? splitTopLevel(inner, ' ') : [];
    const params = parseParams(raw.slice(close + 1).replace(/^;/, ''));
    entries.push({ label, raw, components, params });
  }
  return entries;
}

/**
 * Parse a `Signature` header into label → signature bytes.
 * @param {string} header
 * @returns {Map<string, Uint8Array>}
 */
export function parseSignatureHeader(header) {
  const out = new Map();
  for (const entry of splitTopLevel(String(header), ',')) {
    const eq = entry.indexOf('=');
    if (eq === -1) continue;
    const label = entry.slice(0, eq).trim();
    const v = entry.slice(eq + 1).trim();
    if (!v.startsWith(':') || !v.endsWith(':') || v.length < 2) continue;
    try { out.set(label, base64ToBytes(v.slice(1, -1))); } catch { /* skip malformed */ }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToBase64Url(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * RFC 8037 §A.3 JWK thumbprint for an Ed25519 (OKP) key: SHA-256 over the
 * canonical JSON with members in lexicographic order and no whitespace.
 * @param {{crv: string, kty: string, x: string}} jwk
 * @returns {Promise<string>} base64url, unpadded
 */
export async function jwkThumbprint(jwk) {
  const canonical = `{"crv":"${jwk.crv}","kty":"${jwk.kty}","x":"${jwk.x}"}`;
  const digest = await cryptoObj().subtle.digest('SHA-256', new TextEncoder().encode(canonical));
  return bytesToBase64Url(new Uint8Array(digest));
}

function cryptoObj() {
  const c = globalThis.crypto;
  if (!c || !c.subtle) throw new Error('WebCrypto (globalThis.crypto.subtle) is not available in this runtime');
  return c;
}

// ---------------------------------------------------------------------------
// Request normalisation
// ---------------------------------------------------------------------------

/**
 * Read a header from a Headers instance, a Map, or a plain object,
 * case-insensitively.
 * @param {any} headers
 * @param {string} name
 * @returns {string|null}
 */
export function headerValue(headers, name) {
  if (!headers) return null;
  const lower = name.toLowerCase();
  if (typeof headers.get === 'function') {
    const v = headers.get(lower);
    return v === undefined ? null : v;
  }
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lower) {
      const v = headers[key];
      return Array.isArray(v) ? v.join(', ') : v == null ? null : String(v);
    }
  }
  return null;
}

/**
 * Resolve a derived component (`@method`, `@authority`, …) per RFC 9421 §2.2.
 * @param {string} name
 * @param {{method: string, url: URL}} req
 * @returns {string|null} null when the component is unsupported
 */
function derivedComponent(name, req) {
  switch (name) {
    case '@method': return String(req.method || 'GET').toUpperCase();
    case '@target-uri': return req.url.href;
    case '@authority': return req.url.host.toLowerCase();
    case '@scheme': return req.url.protocol.replace(/:$/, '').toLowerCase();
    case '@request-target': return `${req.url.pathname}${req.url.search}`;
    case '@path': return req.url.pathname;
    case '@query': return req.url.search === '' ? '?' : req.url.search;
    default: return null;
  }
}

/**
 * Build the RFC 9421 signature base for one signature label.
 *
 * @param {Array<string>} components component identifiers, serialised as they appeared
 * @param {string} signatureParamsRaw the verbatim `Signature-Input` value for this label
 * @param {{method: string, url: URL, headers: any}} req
 * @returns {{ok: true, base: string} | {ok: false, missing: string}}
 */
export function buildSignatureBase(components, signatureParamsRaw, req) {
  const lines = [];
  for (const identifier of components) {
    // An identifier may carry its own parameters, e.g. "signature-agent";key="x".
    // The line label is the identifier exactly as serialised; the lookup name is
    // the quoted portion.
    const id = identifier.trim();
    const m = /^"([^"]*)"/.exec(id);
    if (!m) return { ok: false, missing: identifier };
    const name = m[1].toLowerCase();
    const idParams = parseParams(id.slice(m[0].length).replace(/^;/, ''));
    let value;
    if (name.startsWith('@')) {
      value = derivedComponent(name, req);
      if (value === null) return { ok: false, missing: name };
    } else {
      const raw = headerValue(req.headers, name);
      if (raw === null) return { ok: false, missing: name };
      value = String(raw).trim().replace(/\s*\r?\n\s+/g, ' ');
      // RFC 9421 §2.1.2: `;key="k"` selects one member of a Dictionary header,
      // and the covered value is that member re-serialised — not the whole
      // header. Getting this wrong silently produces a wrong signature base.
      if (idParams.key !== undefined) {
        const member = parseDictionary(value).get(String(idParams.key));
        if (!member) return { ok: false, missing: `${name};key="${idParams.key}"` };
        value = serializeMember(member);
      }
    }
    lines.push(`${id}: ${value}`);
  }
  lines.push(`"@signature-params": ${signatureParamsRaw}`);
  return { ok: true, base: lines.join('\n') };
}

// ---------------------------------------------------------------------------
// Key directory
// ---------------------------------------------------------------------------

/**
 * Fetch a signing agent's key directory.
 *
 * @param {string} origin the `Signature-Agent` value (an https origin) or a full directory URL
 * @param {object} opts
 * @returns {Promise<{ok: true, keys: object[]} | {ok: false, error: string}>}
 */
export async function fetchKeyDirectory(origin, opts = {}) {
  const {
    fetchImpl = globalThis.fetch,
    timeoutMs = DEFAULT_DIRECTORY_TIMEOUT_MS,
    cache = null,
  } = opts;

  let url;
  try {
    const u = new URL(origin);
    if (u.protocol !== 'https:') return { ok: false, error: 'directory origin must be https' };
    url = u.pathname === '/' || u.pathname === '' ? new URL(DIRECTORY_PATH, u).href : u.href;
  } catch {
    return { ok: false, error: 'directory origin is not a valid URL' };
  }

  if (cache && typeof cache.get === 'function') {
    const hit = await cache.get(url);
    if (hit) return { ok: true, keys: hit, cached: true };
  }

  if (typeof fetchImpl !== 'function') return { ok: false, error: 'no fetch implementation available' };

  let res;
  const controller = timeoutMs > 0 && typeof AbortController === 'function' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    res = await fetchImpl(url, {
      headers: { accept: 'application/http-message-signatures-directory+json, application/json' },
      ...(controller ? { signal: controller.signal } : {}),
    });
  } catch (e) {
    return { ok: false, error: `directory unreachable: ${e && e.message ? e.message : 'fetch failed'}` };
  } finally {
    if (timer) clearTimeout(timer);
  }

  if (!res || !res.ok) return { ok: false, error: `directory responded ${res ? res.status : 'no response'}` };

  let doc;
  try { doc = await res.json(); } catch { return { ok: false, error: 'directory is not valid JSON' }; }
  const keys = doc && Array.isArray(doc.keys) ? doc.keys : null;
  if (!keys) return { ok: false, error: 'directory has no keys[] array' };

  if (cache && typeof cache.set === 'function') await cache.set(url, keys);
  return { ok: true, keys };
}

// ---------------------------------------------------------------------------
// The verifier
// ---------------------------------------------------------------------------

/**
 * Verify a Web Bot Auth signature on an inbound request.
 *
 * @param {{method?: string, url: string, headers: any}} request
 *   A WHATWG `Request`, or any object with `method`, `url` (absolute) and
 *   `headers` (a `Headers`, a `Map`, or a plain object).
 * @param {object} [opts]
 * @param {string[]} [opts.allowedAgents]  If set, the `Signature-Agent` origin must be one of these.
 * @param {string} [opts.directoryUrl]     Pin the key directory instead of trusting `Signature-Agent`.
 * @param {number} [opts.skewSeconds]      Clock-skew tolerance (default 60).
 * @param {number} [opts.maxAgeSeconds]    Reject signatures older than this even if unexpired.
 * @param {boolean} [opts.requireExpires]  Require an `expires` parameter (default true).
 * @param {number} [opts.now]              Unix seconds; injectable for tests.
 * @param {function} [opts.fetchImpl]      Injectable fetch.
 * @param {number} [opts.timeoutMs]        Directory-fetch timeout (default 5000).
 * @param {{get: function, set: function}} [opts.cache] Directory cache.
 * @returns {Promise<object>} verdict
 */
export async function verifyWebBotAuth(request, opts = {}) {
  const {
    allowedAgents = null,
    directoryUrl = null,
    skewSeconds = DEFAULT_SKEW_SECONDS,
    maxAgeSeconds = null,
    requireExpires = true,
    now = Math.floor(Date.now() / 1000),
    fetchImpl = globalThis.fetch,
    timeoutMs = DEFAULT_DIRECTORY_TIMEOUT_MS,
    cache = null,
  } = opts;

  const headers = request && request.headers;
  const sigInputRaw = headerValue(headers, 'signature-input');
  const sigRaw = headerValue(headers, 'signature');
  if (!sigInputRaw || !sigRaw) {
    return deny('Request carries no Web Bot Auth signature', 'wba_absent');
  }

  let entries, sigs;
  try {
    entries = parseSignatureInput(sigInputRaw);
    sigs = parseSignatureHeader(sigRaw);
  } catch {
    return deny('Signature headers could not be parsed', 'wba_malformed');
  }

  // A request may carry several signatures; take the one tagged web-bot-auth.
  const entry = entries.find((e) => e.params && e.params.tag === WEB_BOT_AUTH_TAG);
  if (!entry) {
    return deny(`No signature tagged "${WEB_BOT_AUTH_TAG}"`, 'wba_no_tagged_signature');
  }
  const signature = sigs.get(entry.label);
  if (!signature) {
    return deny(`Signature-Input names "${entry.label}" but Signature has no such value`, 'wba_malformed');
  }

  const { keyid, alg, created, expires } = entry.params;
  const meta = { label: entry.label, keyid: keyid || null, alg: alg || null, created: created ?? null, expires: expires ?? null };

  if (alg !== undefined && String(alg).toLowerCase() !== SUPPORTED_ALG) {
    return deny(`Unsupported algorithm "${alg}"; this verifier supports only ${SUPPORTED_ALG}`, 'wba_unsupported_alg', meta);
  }
  if (!keyid) return deny('Signature is missing the keyid parameter', 'wba_malformed', meta);

  if (typeof created === 'number' && created > now + skewSeconds) {
    return deny('Signature created in the future', 'wba_not_yet_valid', meta);
  }
  if (requireExpires && typeof expires !== 'number') {
    return deny('Signature is missing the expires parameter', 'wba_malformed', meta);
  }
  if (typeof expires === 'number' && expires < now - skewSeconds) {
    return deny('Signature has expired', 'wba_expired', meta);
  }
  if (maxAgeSeconds != null && typeof created === 'number' && created < now - maxAgeSeconds - skewSeconds) {
    return deny(`Signature older than the ${maxAgeSeconds}s freshness limit`, 'wba_expired', meta);
  }

  // Key discovery. `Signature-Agent` names where to fetch the signer's keys; a
  // platform may pin `directoryUrl` instead and ignore it entirely.
  const agentHeader = headerValue(headers, 'signature-agent');
  const resolved = agentHeader ? resolveSignatureAgent(agentHeader, entry) : null;
  const agent = resolved ? resolved.uri : null;
  meta.signature_agent = agent;
  meta.signature_agent_type = resolved ? resolved.type : null;

  if (agentHeader && !agent) {
    return deny('Signature-Agent header could not be resolved to a URI', 'wba_malformed', meta);
  }
  // `cimd` points at an agent card, a different document from a key directory.
  // Refuse it plainly rather than fetching it and misreading the result.
  if (!directoryUrl && resolved && resolved.type !== 'directory' && resolved.type !== 'jwks_uri') {
    return deny(`Unsupported Signature-Agent type "${resolved.type}"`, 'wba_agent_type_unsupported', meta);
  }

  const source = directoryUrl || agent;
  if (!source) {
    return deny('No Signature-Agent header and no pinned directoryUrl; key cannot be discovered', 'wba_agent_missing', meta);
  }
  if (!directoryUrl && allowedAgents && !allowedAgents.some((a) => sameOrigin(a, agent))) {
    return deny(`Signature-Agent "${agent}" is not on the allowed list`, 'wba_agent_not_allowed', meta);
  }
  // When Signature-Agent is present it MUST be covered by the signature,
  // otherwise an intermediary could redirect key discovery.
  if (agent && !entry.components.some((c) => /^"signature-agent"/i.test(c.trim()))) {
    return deny('Signature-Agent header is present but not covered by the signature', 'wba_agent_unsigned', meta);
  }

  let url;
  try { url = new URL(request.url); } catch { return deny('Request URL is not absolute', 'wba_malformed', meta); }

  const built = buildSignatureBase(entry.components, entry.raw, { method: request.method, url, headers });
  if (!built.ok) {
    return deny(`Signature covers "${built.missing}", which is absent from the request`, 'wba_covered_component_missing', meta);
  }

  const dir = await fetchKeyDirectory(source, { fetchImpl, timeoutMs, cache });
  if (!dir.ok) {
    // Infrastructure failure, not a credential failure. Retryable.
    return deny(dir.error, 'wba_directory_error', { ...meta, retryable: true });
  }

  const jwk = dir.keys.find((k) => k && k.kid === keyid);
  if (!jwk) {
    return deny(`Key "${keyid}" is not published in the directory`, 'wba_key_not_found', meta);
  }
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string') {
    return deny('Published key is not an Ed25519 OKP key', 'wba_unsupported_key', meta);
  }

  // keyid MUST be the JWK thumbprint. Checking it stops a directory naming a
  // key one thing and publishing another.
  let thumb;
  try { thumb = await jwkThumbprint(jwk); } catch { thumb = null; }
  if (thumb && thumb !== keyid) {
    return deny('keyid does not match the JWK thumbprint of the published key', 'wba_keyid_mismatch', meta);
  }

  let ok = false;
  try {
    const key = await cryptoObj().subtle.importKey(
      'jwk',
      { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
      { name: 'Ed25519' },
      false,
      ['verify'],
    );
    ok = await cryptoObj().subtle.verify('Ed25519', key, signature, new TextEncoder().encode(built.base));
  } catch (e) {
    return deny(`Signature could not be checked: ${e && e.message ? e.message : 'crypto error'}`, 'wba_verify_error', { ...meta, retryable: true });
  }

  if (!ok) return deny('Signature did not verify against the published key', 'wba_bad_signature', meta);
  return accept(meta);
}

/**
 * Resolve the `Signature-Agent` header to the URI its keys are published at.
 *
 * The header appears in two shapes in the wild, and picking the wrong one sends
 * key discovery to the wrong place:
 *
 *   Signature-Agent: "https://signer.example"                 — a bare String
 *   Signature-Agent: agent2="https://signer.example"          — a Dictionary
 *
 * In the Dictionary form the member is named by the covered component's
 * `;key="…"` parameter; absent that, by the signature's own label. Members may
 * carry `;type=` — `directory` (default), `jwks_uri`, or `cimd`.
 *
 * @param {string} header raw `Signature-Agent` value
 * @param {{label: string, components: string[]}} entry the selected signature
 * @returns {{uri: string, type: string} | null}
 */
export function resolveSignatureAgent(header, entry) {
  const raw = String(header).trim();
  const parts = splitTopLevel(raw, ';');
  const typed = parseTypedItem(parts[0] || raw);
  // A bare quoted String is the whole value — no dictionary lookup to do.
  if (typed.t === 's') {
    const params = parseParams(parts.slice(1).join(';'));
    return { uri: String(typed.v), type: params.type ? String(params.type) : 'directory' };
  }

  const dict = parseDictionary(raw);
  if (!dict.size) return null;

  // Which member? The covered component may name it explicitly.
  let key = null;
  for (const c of entry.components || []) {
    const id = c.trim();
    const m = /^"([^"]*)"/.exec(id);
    if (!m || m[1].toLowerCase() !== 'signature-agent') continue;
    const p = parseParams(id.slice(m[0].length).replace(/^;/, ''));
    if (p.key !== undefined) key = String(p.key);
    break;
  }
  const member = (key !== null && dict.get(key)) || dict.get(entry.label) || null;
  if (!member || member.item.t !== 's') return null;

  const type = member.params.find(([k]) => k === 'type');
  return { uri: String(member.item.v), type: type ? String(type[1].v) : 'directory' };
}

function sameOrigin(a, b) {
  if (!a || !b) return false;
  try { return new URL(a).origin === new URL(b).origin; } catch { return a === b; }
}

/**
 * Compose Web Bot Auth with AXIS verification.
 *
 * The two answer different questions — *who is this software* versus *what may
 * this party do* — so a platform usually wants one of three postures:
 *
 *   'either' (default) — accept a valid Web Bot Auth signature OR a valid AIT.
 *                        Widest door; use it to admit well-known crawlers
 *                        alongside AXIS agents.
 *   'axis'             — AXIS only. Web Bot Auth is recorded if present but
 *                        never sufficient, because it carries no authority.
 *   'both'             — require both. Strongest, and the right default for
 *                        anything that writes.
 *
 * @param {{method?: string, url: string, headers: any}} request
 * @param {object} opts
 * @param {'either'|'axis'|'both'} [opts.mode]
 * @param {function} [opts.verifyAxis] async (request) => verdict — usually a closure over verifyAgent()
 * @param {object} [opts.webBotAuth] options forwarded to verifyWebBotAuth()
 * @returns {Promise<object>} verdict with `web_bot_auth` and `axis` sub-verdicts
 */
export async function webBotAuthGate(request, opts = {}) {
  const { mode = 'either', verifyAxis = null, webBotAuth = {} } = opts;

  const wba = await verifyWebBotAuth(request, webBotAuth);
  const axis = verifyAxis ? await verifyAxis(request) : null;
  const both = { web_bot_auth: wba, axis };

  if (mode === 'axis') {
    if (!axis) return deny('No AXIS verifier configured', 'gate_misconfigured', both);
    return axis.accepted ? accept(both) : deny(axis.reason, axis.code, both);
  }
  if (mode === 'both') {
    if (!wba.accepted) return deny(wba.reason, wba.code, both);
    if (!axis) return deny('No AXIS verifier configured', 'gate_misconfigured', both);
    return axis.accepted ? accept(both) : deny(axis.reason, axis.code, both);
  }
  // 'either'
  if (wba.accepted) return accept(both);
  if (axis && axis.accepted) return accept(both);
  // Prefer the more actionable refusal: an AXIS denial names a remediation.
  const primary = axis && axis.code ? axis : wba;
  return deny(primary.reason, primary.code, both);
}
