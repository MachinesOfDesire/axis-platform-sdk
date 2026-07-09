/**
 * SDK version, surfaced on every outbound registry request so the registry can
 * do version-aware handling later (observability / future negotiation). This is
 * purely additive — the registry ignores it today.
 *
 * Zero-dependency + multi-runtime (Node, Cloudflare Workers, browsers) means we
 * cannot portably import package.json at runtime, so the version lives here as a
 * constant. It MUST match the `version` field in package.json; test/version.test.js
 * asserts they stay in sync.
 */
export const SDK_VERSION = '0.3.1';

/** Value sent in the X-AXIS-SDK-Version header (and usable as a User-Agent). */
export const SDK_USER_AGENT = `axis-platform-sdk/${SDK_VERSION}`;
