# GouveaTech Security

A small, framework-independent security toolkit for PHP 8.1+ with no runtime
third-party dependencies. This package is a **preview at v0.1.0**; its public
API may change before a stable 1.0 release.

- Source: <https://github.com/gouveatech/security>
- Packagist: <https://packagist.org/packages/gouveatech/security>

## Installation

After the Packagist listing is active, install with:

```sh
composer require gouveatech/security
```

The package page is <https://packagist.org/packages/gouveatech/security>.
PHP's `ext-hash` is required; `ext-session` is needed only for the native
session-backed CSRF store.

## Features

- Cryptographically secure hex tokens, URL-safe tokens, and opaque IDs.
- Password hashing, verification, and rehash checks using PHP's password API.
- CSRF protection with a native PHP session adapter and a pluggable store.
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
example `php examples/csrf-session.php`.

## Security and compatibility

Read [the threat model](docs/THREAT-MODEL.md) before integrating these
primitives. See [SECURITY.md](SECURITY.md) for vulnerability reporting and
[CHANGELOG.md](CHANGELOG.md) for release notes.

## Development

```sh
composer install
composer validate --strict
composer test
composer analyse
composer audit --locked
```

The GitHub Actions workflow runs these checks on PHP 8.1 through 8.5.
