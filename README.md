# GouveaTech Security

A small, framework-independent security toolkit for PHP 8.1+ with no runtime
third-party dependencies. Version `0.2.0` is a source-available release in the
`0.2.x` series. The published `0.1.1` release remains under its original MIT terms. As with other `0.x` versions, the API may evolve before `1.0.0`.

- Source: <https://github.com/gouveatech/security>
- Packagist: <https://packagist.org/packages/gouveatech/security>

## Installation

Install the official package from Packagist:

```sh
composer require gouveatech/security:^0.2.0
```

The package page is <https://packagist.org/packages/gouveatech/security>.
PHP's `ext-hash` is required; `ext-session` is needed only for the native
session-backed CSRF store. The PSR-15 middleware needs `psr/http-message`,
`psr/http-server-middleware` and a PSR-17 response factory (for example
`nyholm/psr7`); install them only if you use the middleware.

## Features

- Cryptographically secure hex tokens, URL-safe tokens, and opaque IDs.
- Password hashing, verification, and rehash checks using PHP's password API.
- CSRF protection with a native PHP session adapter and a pluggable store.
- PSR-15 CSRF middleware for header, form and JSON tokens.
- PSR-15 CORS middleware with exact origin matching and validated policies.
- HMAC-signed URLs with expiry, key rotation, purpose, tenant, method and host binding.
- SHA-2 HMAC signing and verification.
- HTTP security header profiles and validated cookie options.
- No framework assumptions and no runtime third-party dependencies.

## Quick start

### Tokens

```php
use GouveaTech\Security\Token\TokenGenerator;

$tokens = new TokenGenerator();
$token = $tokens->urlSafe();
if (TokenGenerator::matches($token, $_POST['token'] ?? null)) {
    // Continue with the application-specific check.
}
```

Tokens contain 32 random bytes by default. `hex()` returns hexadecimal text;
`urlSafe()` and `opaqueId()` return unpadded Base64URL text. Never log bearer
tokens or place them in URLs.

### Passwords

```php
use GouveaTech\Security\Password\PasswordHasher;

$hasher = new PasswordHasher();
$hash = $hasher->hash($password); // Store only the hash.

if ($hasher->verify($submittedPassword, $hash)) {
    if ($hasher->needsRehash($hash)) {
        $hash = $hasher->hash($submittedPassword);
        // Persist the new hash after successful authentication.
    }
}
```

`PASSWORD_DEFAULT` is selected by default. Argon2id can be selected explicitly
when the PHP runtime supports it: `new PasswordHasher('argon2id')`.

### CSRF

```php
use GouveaTech\Security\Csrf\CsrfProtector;
use GouveaTech\Security\Csrf\NativeSessionCsrfTokenStore;

// The application must start and configure the session first.
$csrf = new CsrfProtector(new NativeSessionCsrfTokenStore());
$token = $csrf->issueToken();
```

Escape `$token` when rendering it into an HTML form. Verify it on every
state-changing request and keep `GET` read-only. The default lifetime is two
hours; up to 64 open-form tokens are retained. Verification does not consume a
token. A custom store may implement `CsrfTokenStoreInterface`; its `add()` must
atomically prune expired tokens, evict earliest-expiring tokens at capacity,
and store the new token.

### CSRF middleware (PSR-15)

```php
use GouveaTech\Security\Csrf\CsrfProtector;
use GouveaTech\Security\Http\Csrf\CsrfMiddleware;
use GouveaTech\Session\Contract\SessionManagerInterface;
use GouveaTech\Session\Csrf\SessionCsrfTokenStore;

// After the session middleware: one protector per request, backed by the request session.
$csrf = new CsrfMiddleware(
    static fn ($request) => new CsrfProtector(new SessionCsrfTokenStore(
        $request->getAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE),
    )),
    $psr17ResponseFactory,
);
```

Every method except `GET`, `HEAD` and `OPTIONS` needs a token, read from the
`X-CSRF-Token` header, the `_token` form field (the field the GouveaTech Form
Builder renders) or the top-level `_token` field of a JSON body. The middleware
refuses, with a generic `403` that is never cached:

- a missing, invalid or expired token;
- a token repeated within one source, or one that is not a single string;
- different tokens in different sources (the same token in two sources is fine);
- a token in the query string;
- a `GET`, `HEAD` or `OPTIONS` request that carries `_method` or an
  `X-HTTP-Method-Override`-style header, which a later override layer could
  turn into a state-changing request;
- a browser request marked `Sec-Fetch-Site: cross-site`.

`CsrfOptions` renames the header and fields, disables JSON, and enables an
optional `Origin` check (`checkOrigin: true`, plus `trustedOrigins`). Pass
`onFailure` to build your own refusal response from a `CsrfFailureReason`.

For seekable urlencoded and JSON bodies within `maxInspectedBodyBytes` (1 MiB
by default), the raw body is authoritative: duplicate or malformed JSON token
fields are refused, and a parsed token that disagrees with the raw form token
is refused. Conflicting `Content-Type` headers are also refused. For multipart
bodies, non-seekable streams or larger bodies, duplicate inspection is not
possible and the parsed token must still be valid. CSRF tokens are not
consumed: this is CSRF protection, not idempotency or replay protection.

### CORS middleware (PSR-15)

```php
use GouveaTech\Security\Http\Cors\CorsMiddleware;
use GouveaTech\Security\Http\Cors\CorsPolicy;

$cors = new CorsMiddleware(new CorsPolicy(
    allowedOrigins: ['https://app.example.com'],
    allowedMethods: ['GET', 'POST', 'PUT'],
    allowedHeaders: ['Content-Type', 'X-CSRF-Token'],
    exposedHeaders: ['X-Request-Id'],
    allowCredentials: true,
    maxAge: 600,
), $psr17ResponseFactory);
```

Origins are compared exactly: no patterns, no subdomain wildcards, and the
request's origin is echoed only when it is on the list. `CorsPolicy` refuses
`*` with credentials, `null`, wildcard headers, `Set-Cookie` as an exposed
header, `TRACE`/`CONNECT`, and origins that are not exact
`scheme://host[:port]` values. Use `CorsPolicy::allowAnyOrigin()` for a public,
credential-free API. Preflights are answered by the middleware (`204` when
allowed, `403` otherwise); `Vary: Origin` is always added. CORS only controls
what scripts may read: keep authentication and CSRF protection on
state-changing endpoints.

### Signed URLs

```php
use GouveaTech\Security\SignedUrl\SigningKey;
use GouveaTech\Security\SignedUrl\SigningKeyring;
use GouveaTech\Security\SignedUrl\UrlSigner;

$signer = new UrlSigner(new SigningKeyring(
    new SigningKey('2027-01', $currentSecret),   // signs
    new SigningKey('2026-12', $previousSecret),  // still verifies until its URLs expire
));
$url = $signer->sign('https://files.example.com/invoices/42?format=pdf', 'invoice.download', 600, 'GET', $tenantId, bindHost: true);

$status = $signer->verifyRequest($request, 'invoice.download', $tenantId);
if (!$status->isValid()) { /* 403, or 410 for VerificationStatus::Expired */ }
```

The HMAC-SHA256 signature covers the method, path, every query parameter, the
purpose, the tenant, the expiry, the key identifier and, with `bindHost`, the
scheme and host. Purpose and tenant are not written into the URL. URLs must be
canonical: no fragment, dot segments, backslash, encoded `%` (to prevent a second
URL-decoding layer), `+` in the query, lower-case or needless percent-encoding,
`%2F` in the path, value-less or duplicate
parameters (including names PHP would merge, such as `a.b` and `a_b`).
Parameters starting with `gt_` are reserved. A signed URL can be used any
number of times until it expires; single use needs a shared store with atomic
consumption, which this package does not provide. With
`gouveatech/multitenant`, pass `TenantId::canonicalValue()` as the tenant.

### HMAC

```php
use GouveaTech\Security\Crypto\Hmac;

$key = random_bytes(32); // Keep this key secret and load it from secure config.
$signature = Hmac::sign('sha256', $message, $key);
$valid = Hmac::verify('sha256', $message, $signature, $key);
```

Only SHA-256, SHA-384, and SHA-512 are accepted. HMAC provides integrity and
authenticity, not encryption. Sign a canonical message that includes the
context, audience, and freshness data your application requires.

### Response headers and cookies

```php
use GouveaTech\Security\Http\SecurityHeaders;
use GouveaTech\Security\Http\CookieOptions;

$headers = SecurityHeaders::recommended()
    ->withContentSecurityPolicy("default-src 'self'; object-src 'none'")
    ->withStrictTransportSecurity(31536000);

$cookieOptions = (new CookieOptions())->toArray();
```

The builders return values; your application decides when to send them. Review
the CSP against your app before enabling it. Add HSTS only when HTTPS is
permanent for the relevant host and subdomains.

## Executable examples

After installing the development dependencies, run `composer test`; the suite
executes every file under `examples/`. You can also run them individually, for
example `php examples/signed-urls.php` or `php examples/csrf-middleware.php`.
The examples also run from `vendor/gouveatech/security/examples/` in a project
that installed the package.

## Security and compatibility

Read [the threat model](docs/THREAT-MODEL.md) and
[the architecture notes](docs/ARCHITECTURE.md) before integrating these
primitives; notes for AI coding agents are in [docs/ai/README.md](docs/ai/README.md). See [SECURITY.md](SECURITY.md) for vulnerability reporting and
[CHANGELOG.md](CHANGELOG.md) for release notes.

## Development

```sh
composer install
composer check   # validate, lint, test, analyse, audit
php scripts/consumer-check.php
php scripts/minimal-check.php
php scripts/session-integration.php ../session 12b3f964befa51eaf31ab8ce37993c92666e236f
```

The GitHub Actions workflow runs these checks on PHP 8.1 through 8.5 on Ubuntu
and Windows, installs the package in isolated Composer consumers with and
without the PSR packages, and runs a pinned audit integration. After the
`0.1.1` GitHub Release, the release workflow also runs the public integration
against Packagist distributions for Session, Security and the stable framework
packages on PHP 8.1 and 8.5 on Ubuntu and Windows.

## License

Version 0.2.0 is source-available under the MIT License, Commons Clause 1.0 and GouveaTech Commercial Integration and Attribution Addendum 1.0. It permits free use, study, modification, redistribution and integration into commercial software and paid SaaS products with substantial independent functionality, including where the package contributes substantially to product value. Selling or hosting the Software itself, or a substantially equivalent renamed or mechanically modified package, remains restricted. Preserve original notices and identify authorship accurately. The published 0.1.1 release remains under its original terms. This is not an OSI-approved Open Source license. See [LICENSE](LICENSE).
