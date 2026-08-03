# Versioning, and what 1.0 will mean

## Today: pre-1.0

`axis-platform-sdk` is `0.x`. Under semver that means the public surface may
still change, and the **minor** is the breaking-change slot: `0.5 → 0.6` is
allowed to break you, `0.5.0 → 0.5.1` is not.

**This has a consequence that catches people out.** A caret range pins to the
minor for `0.x` versions:

```
^0.5.0   accepts 0.5.1, 0.5.9      does NOT accept 0.6.0
^1.5.0   accepts 1.6.0, 1.9.0      does NOT accept 2.0.0
```

So while we are pre-1.0, a caret **silently stops delivering updates** the
moment the minor moves — including security fixes — with no error and no
signal. Until 1.0, either pin an exact version and watch
[Releases](https://github.com/MachinesOfDesire/axis-platform-sdk/releases), or
use `>=0.5.0 <1.0.0` if you accept that additive minors land automatically.

## What 1.0 will mean

Not "we think it's finished." A specific, checkable promise:

> **The frozen surface below will not change incompatibly without a major
> version bump.** A caret range becomes safe. Deprecations get a minor release
> and a Release note before removal, never a silent change.

1.0 is a commitment we choose to make, not a milestone reached by accumulating
enough minors. There is no ceiling on `0.x` — `0.17` is a perfectly ordinary
version number.

## The frozen surface

These are the things a 1.0 promise would cover. Everything else is internal and
may change in any release.

**Verification and authorization** — the reason to install this at all.

| export | promise |
|---|---|
| `verifyAgent(token, opts)` | signature, and the verdict shape it returns |
| `Verdict` fields | `accepted`, `reason`, `code`, `retryable` |
| refusal `code` values | existing codes keep their meaning; new ones may be added |
| `scopeCovers`, `coversAll` | scope-matching semantics |
| `axisGate`, `aitGate` | signature and gate contract |
| `extractToken`, `denialResponse`, `denialInfo` | the request→token and refusal→response seams |
| `verifyWebBotAuth`, `webBotAuthGate` | signature and verdict shape |

**Subpath exports** — the import paths themselves are part of the contract:

```
axis-platform-sdk            axis-platform-sdk/scope       axis-platform-sdk/gate
axis-platform-sdk/express    axis-platform-sdk/authorizer  axis-platform-sdk/manifest
axis-platform-sdk/ledger     axis-platform-sdk/blocklist   axis-platform-sdk/reportback
axis-platform-sdk/webbotauth
```

Removing or renaming one of these is a major bump.

**Runtime support** — Node 20+, Cloudflare Workers, and modern browsers, with
**zero runtime dependencies**. Adding a required dependency is a breaking change
for the platforms this targets, so it is a major bump, not a minor one.

**Wire behaviour** that other systems can observe:

- the `X-AXIS-SDK-Version` request header
- the registry `/verify` contract, versioned separately by protocol major
- **outage posture**: infrastructure failures deny as `retryable: true` and are
  never reported as credential failures. Platforms build retry logic on this.

## Explicitly NOT frozen

- **Internals.** `SDK_VERSION` and `SDK_USER_AGENT` are not re-exported from the
  main entry on purpose; they are implementation detail.
- **The Web Bot Auth parsing helpers** — `parseSignatureInput`,
  `parseSignatureHeader`, `parseDictionary`, `resolveSignatureAgent`,
  `buildSignatureBase`, `headerValue`. Exported so platforms that need the
  pieces are not forced to reimplement them, but they track IETF drafts that are
  still moving. `verifyWebBotAuth` and `webBotAuthGate` are the stable pair.
- **Ed25519-only verification.** Web Bot Auth inherits the IANA HTTP Message
  Signature registry, so more algorithms are permitted by the spec than this
  verifies. Adding one is additive and would be a minor.

## What has to be true before we call it 1.0

1. The frozen surface above is agreed and has not changed for a release or two.
2. At least one integration we did not write ourselves is running against it.
   1.0 is a promise to other people; making it with no external consumer is
   guessing at what they depend on.
3. The Web Bot Auth drafts have stabilised enough that the helper surface is not
   obviously about to move — or the helpers are explicitly excluded, as above.

Point 2 is the real gate. The rest is bookkeeping.
