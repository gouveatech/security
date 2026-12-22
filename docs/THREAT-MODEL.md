# Threat model

This library provides small security primitives for PHP applications. It does
not secure an application automatically. The application remains responsible
for identity, authorization, transport security, storage, request routing,
output encoding, and operational controls.

## Scope and assumptions

- PHP 8.1 or newer and its cryptographic primitives are correctly installed.
- The operating system's secure random source is available. If it is not,
  token generation fails; the library does not fall back to weak randomness.
- The application protects its process, session store, database, configuration,
  and secret-management system from unauthorized access.
- Examples and tests use synthetic values only.

Out of scope: authentication flows, authorization, session fixation defense,
JWT or OAuth, encryption and key management, rate limiting, ORM/database access,
HTML escaping, and deployment configuration. Framework integration is limited
to the optional PSR-15 middleware described below.

## Assets and threats

| Asset | Threat | Library guarantee | Remaining responsibility |
|---|---|---|---|
| Random tokens and opaque IDs | Guessing or predictable values | Uses `random_bytes`; length is bounded; no insecure fallback | Store tokens safely, expire/revoke them, and avoid exposing them in logs or URLs |
| Password hashes | Plaintext password disclosure or weak digest selection | Uses PHP password hashing and verification APIs; permits `PASSWORD_DEFAULT` and supported Argon2id; exposes rehash checks | Enforce password policy, protect hashes, rate-limit login, and rehash after successful verification when needed |
| CSRF tokens | Cross-site request forgery against authenticated state changes | Per-session random tokens, bounded expiry and capacity, multiple outstanding forms, strict token comparison | Start and secure the session, validate every state-changing request, keep GET read-only, and encode tokens in HTML |
| HMAC signatures | Message modification or forgery | Explicit SHA-2 allowlist, minimum key length, canonical Base64URL, constant-time digest comparison | Generate and rotate keys securely; bind all relevant context, freshness, and audience into the message; HMAC is not encryption |
| Response headers | Header injection or unsafe defaults | Validates names and rejects control characters; gives conservative baseline and explicit opt-in CSP/HSTS | Send headers before output; adapt CSP to the app; enable HSTS only after HTTPS and subdomain readiness |
| CSRF middleware decisions | Token smuggling through duplicates, arrays, conflicting sources, query strings, method override on safe methods, cross-site requests | Single-string token per source, conflicts refused, raw-body duplicate scan within limits, override on safe methods refused, `Sec-Fetch-Site` and optional `Origin` checks, generic uncached `403` | Order the middleware after the session middleware, keep the inspected-body limit appropriate, and do not apply method override before the CSRF check |
| CORS responses | Reading authenticated responses from another origin; cache poisoning across origins | Exact origin allowlist, no reflection of unlisted origins, no `*` with credentials, preflight answered without reaching handlers, `Vary: Origin` | Keep the allowlist minimal; authenticate and authorize every request; CORS is not access control |
| Signed URLs | Tampering, reuse for another resource, tenant, purpose, method or host, parameter smuggling, key compromise | Canonical URL parsing, HMAC-SHA256 over every component, constant-time check, key identifiers with rotation, expiry checked only for authentic URLs | Short lifetimes, secret storage and rotation, no logging of full URLs, a shared store if single use is required |
| Cookie attributes | Accidental insecure cookie options | Secure/HttpOnly defaults, SameSite validation, and `SameSite=None` requires Secure | Set session cookies correctly and pair them with TLS, session rotation, authorization, and CSRF checks |

## CSRF integration

Start the PHP session explicitly before constructing or using
`NativeSessionCsrfTokenStore`. Protect state-changing `POST`, `PUT`, `PATCH`, and
`DELETE` requests, including AJAX calls; keep `GET` and other safe methods free
of state changes. Render the issued token in an escaped hidden form field or a
request header, then pass untrusted input to `verify()` on the server. Do not
put CSRF tokens in URLs.

The default store retains multiple unexpired form tokens so open tabs continue
to work. Verification does not consume a token. Tokens expire after two hours
by default; at capacity the earliest-expiring token is evicted. The native PHP
session adapter relies on PHP session locking for serialized updates. Custom
shared stores must implement the interface's atomic add/prune/cap contract.

CSRF tokens do not stop same-origin script execution (XSS), compromised
browsers, malicious extensions, or requests made by an authorized user. SameSite
cookies are defense in depth, not a replacement for token validation.

### Middleware

`CsrfMiddleware` treats every method except `GET`, `HEAD` and `OPTIONS` as
state-changing. It reads the token from one header, the parsed form field and
the top-level JSON field. A token present in several sources must be identical;
repeated values in one source, arrays and non-strings are refused. PHP's body
parser and `json_decode()` keep only the last duplicate, so the middleware scans
the raw body when the stream is seekable and within `maxInspectedBodyBytes`.
For inspectable urlencoded and JSON bodies, raw bytes are authoritative and
disagreement with a parsed form token is refused. Invalid JSON and conflicting
`Content-Type` fields fail closed. It cannot inspect multipart bodies,
non-seekable streams or larger bodies; there the parsed value decides and must
itself be a valid token, so an attacker still needs a valid token.

A `GET`/`HEAD`/`OPTIONS` request carrying `_method` or an override header is
refused, because an override layer running later could turn it into a
state-changing request that skipped CSRF validation. Run any method-override
middleware before this one, so the CSRF check sees the effective method.

`Sec-Fetch-Site: cross-site` is refused even with a valid token (defense in
depth for browsers that send Fetch Metadata). The optional `Origin` check
compares with the request's own origin and an explicit list; behind a
TLS-terminating proxy the request URI may carry `http`, so configure
`trustedOrigins` or leave the check off.

## CORS

`CorsMiddleware` never reflects an origin that is not on the exact allowlist,
treats repeated or malformed `Origin` headers as absent, answers preflights
without calling the handler, replaces CORS headers set by inner handlers, and
adds `Vary: Origin` (unless the policy is the public `*` policy, whose responses
do not vary). Disallowed requests still reach the handler: CORS restricts
reading responses in browsers, not sending requests.

## Signed URLs

The canonical form rejects every encoding with more than one reading: fragments,
backslashes, dot segments, encoded percent signs (which could introduce a second
decoding layer), encoded unreserved characters, lower-case escapes,
`%2F` and `%5C` in the path, control characters, `+` in the query, value-less
parameters, and duplicates after decoding or after PHP's name mangling. Purpose
and tenant are signed but not written into the URL, so a URL checked for
another purpose or tenant fails. Expiry is reported only for authentic URLs.
Verification performs no I/O and keeps no state, so a signed URL can be replayed
until it expires.

## Cryptographic helpers

Base64URL is encoding, not encryption. HMAC authenticates integrity under a
shared secret but does not hide the message. Use at least 32 bytes of
cryptographically random key material, keep keys out of source control and
logs, and define rotation and context separation in the application. Password
hashes are one-way verifiers, not reversible encryption.

## Headers and cookies

`recommended()` intentionally omits CSP and HSTS because their values depend
on the application and deployment. `strictSameOrigin()` is only a starter CSP:
test it against the application's scripts, styles, frames, and form flows.
HSTS can affect future browser visits and subdomains; enable it only for a
domain whose HTTPS setup is ready. The builders return values and do not send
headers or cookies themselves.

Cookie flags reduce exposure but do not prevent session theft, fixation,
authorization errors, or XSS. Use HTTPS, secure session configuration, session
ID rotation after authentication changes, and server-side authorization.

## Known limitations

- The `0.1.x` API is a preview and may change.
- CSRF tokens and signed URLs are not single-use; replay protection requires an
  application-side shared store with atomic consumption.
- Duplicate CSRF parameters are invisible in multipart, non-seekable or bodies
  larger than the inspection limit.
- Security depends on PHP, platform randomness, application integration, and
  secret storage.
- This package does not make security decisions about an application's
  routes, users, permissions, or data.
