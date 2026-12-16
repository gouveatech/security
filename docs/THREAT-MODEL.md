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
HTML escaping, framework integration, and deployment configuration.

## Assets and threats

| Asset | Threat | Library guarantee | Remaining responsibility |
|---|---|---|---|
| Random tokens and opaque IDs | Guessing or predictable values | Uses `random_bytes`; length is bounded; no insecure fallback | Store tokens safely, expire/revoke them, and avoid exposing them in logs or URLs |
| Password hashes | Plaintext password disclosure or weak digest selection | Uses PHP password hashing and verification APIs; permits `PASSWORD_DEFAULT` and supported Argon2id; exposes rehash checks | Enforce password policy, protect hashes, rate-limit login, and rehash after successful verification when needed |
| CSRF tokens | Cross-site request forgery against authenticated state changes | Per-session random tokens, bounded expiry and capacity, multiple outstanding forms, strict token comparison | Start and secure the session, validate every state-changing request, keep GET read-only, and encode tokens in HTML |
| HMAC signatures | Message modification or forgery | Explicit SHA-2 allowlist, minimum key length, canonical Base64URL, constant-time digest comparison | Generate and rotate keys securely; bind all relevant context, freshness, and audience into the message; HMAC is not encryption |
| Response headers | Header injection or unsafe defaults | Validates names and rejects control characters; gives conservative baseline and explicit opt-in CSP/HSTS | Send headers before output; adapt CSP to the app; enable HSTS only after HTTPS and subdomain readiness |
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
- Security depends on PHP, platform randomness, application integration, and
  secret storage.
- This package does not make security decisions about an application's
  routes, users, permissions, or data.
