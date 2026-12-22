# Security policy

## Supported versions

Security fixes target the latest published stable release in the `0.1.x`
series. Consumers should use the latest patch version; older patch releases
may not receive fixes. Version `0.1.1` is a stable additive release, while the
API can still evolve before `1.0.0`.

## Reporting a vulnerability

Please do not publish an exploitable vulnerability in a public issue. Contact
the repository owner through GitHub's private vulnerability reporting for
`gouveatech/security`, including the affected version, impact, and a minimal
reproduction. Do not include real user data or live secrets.

This package supplies security primitives; it is not a substitute for an
application security review. See [the threat model](docs/THREAT-MODEL.md) for
guarantees and limitations.

## Guarantees of the 0.1.1 additions

- **CSRF middleware:** every non-safe method needs a token that `CsrfProtector`
  verifies in constant time; missing, invalid, expired, repeated, non-string,
  conflicting and query-string tokens are refused, as are method overrides on
  safe methods and requests the browser marks as cross-site. Refusals are a
  generic `403` with `Cache-Control: no-store`.
- **CORS middleware:** origins are matched exactly and never reflected unless
  listed; `*` is never combined with credentials; insecure policies are refused
  when built; `Vary: Origin` is sent unless the policy is the public `*` policy.
- **Signed URLs:** HMAC-SHA256 over a canonical form of method, path, query,
  purpose, tenant, expiry, key identifier and optional host; constant-time
  comparison; ambiguous or duplicate parameters are refused; keys rotate
  through a keyring; secrets are redacted from `var_dump()` and cannot be
  serialized.

## What they do not guarantee

- CSRF tokens and signed URLs are reusable until they expire. They are not
  idempotency keys and do not stop replay; single use needs a shared store with
  atomic consumption.
- Duplicate CSRF parameters in multipart, non-seekable or very large bodies are
  invisible after PHP's parser kept the last one; that value must still be a
  valid token.
- CORS controls what browser scripts can read. It does not authenticate or
  authorize requests.
- Signed URLs are bearer links: anyone who obtains one can use it until it
  expires. Keep lifetimes short and do not log full signed URLs.
