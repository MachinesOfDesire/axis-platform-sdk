# Web Bot Auth interop vectors

`web-bot-auth-vectors.json` holds the Ed25519 test vectors published by the
Cloudflare Research reference implementation of Web Bot Auth
(<https://github.com/cloudflareresearch/web-bot-auth>, Apache-2.0), reused here
under that licence.

They matter because everything else in `test/webbotauth.test.js` signs with a
key this repository generated moments earlier. A round trip against your own
signer proves self-consistency, not interoperability — it passes just as
happily if your signature base is wrong in a way your signer shares. These
vectors were produced by an independent implementation, so they fail if this
SDK's reading of RFC 9421 and the Web Bot Auth drafts diverges from anyone
else's. They did fail, twice, before the reading was corrected.

## What is in the file

| group | contents |
|---|---|
| `v1` | architecture draft v1 vectors — bare-String `Signature-Agent` |
| `v2` | architecture draft v2 vectors — Dictionary `Signature-Agent`, covered via `;key=` |
| `signature_agent_shapes` | the three documented `Signature-Agent` header forms and the URI each must resolve to |

Only the Ed25519 vectors are kept. The upstream file also carries RSA-PSS
(`PS512`) vectors; this SDK verifies Ed25519 only, which is a deliberate scope
choice recorded in `src/webbotauth.js`.

Private key material (`d`) has been stripped. Verification never needs it, and
a published private test key in a repository is an unhelpful thing for a
secret scanner to find.

## The key is also live

The Ed25519 vectors sign with the same key Cloudflare publishes at

    https://http-message-signatures-example.research.cloudflare.com/.well-known/http-message-signatures-directory

so the same vectors can be replayed against a real third-party key directory
with nothing mocked anywhere in the path. `npm run interop:live` does exactly
that. It is kept out of `npm test` because the default suite must not depend on
someone else's uptime — a directory outage is not a test failure.

## Refreshing

Re-extract from upstream rather than editing by hand. The `v1` vectors expired
in January 2025 and the `v2` vectors expire in 2124; the tests pin `now` to the
vector's own `created` time so neither set rots.
