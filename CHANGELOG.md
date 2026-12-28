# Changelog

## 0.2.0 - 2026-12-27

- Apply the approved GouveaTech source-available license terms. The published 0.1.1 release remains under its original terms.
- Update the development integration to public HTTP `^0.2.0`; no PHP API or runtime requirements changed.

## [0.1.1] - 2026-12-22

Additive release: every public contract of 0.1.0 is unchanged.

### Added

- `Http\Csrf\CsrfMiddleware` (PSR-15) with `CsrfOptions` and `CsrfFailureReason`: tokens from header, form field or JSON field; refusal of missing, invalid, repeated, non-string, conflicting and query-string tokens, method overrides on safe methods and cross-site Fetch Metadata; optional Origin check; raw-body duplicate detection within documented limits.
- `Http\Cors\CorsMiddleware` (PSR-15) and `CorsPolicy`: exact origin allowlist, preflight handling, credentials, exposed headers, Max-Age, `Vary: Origin`; insecure policies refused.
- `SignedUrl\UrlSigner`, `SigningKey`, `SigningKeyring` and `VerificationStatus`: HMAC-SHA256 signed URLs with canonicalization, expiry, key rotation, purpose, tenant, method and optional host binding.
- `Clock\ClockInterface` and `SystemClock`; `CsrfProtector` accepts an optional clock as its last constructor argument.
- `Http\Origin` for strict origin syntax.
- PSR packages are optional (`suggest`); the toolkit still has no runtime dependency beyond PHP.
- Tests through the published GouveaTech Core and HTTP pipeline, isolated Composer consumer and minimal-install checks, and a public integration harness for `gouveatech/session`.
- Architecture notes and notes for AI coding agents.

### Fixed

- The examples only ran from the repository; they now also run from `vendor/gouveatech/security/examples/`.
- Static analysis now covers tests, examples and scripts; the pre-existing tests were fixed accordingly.

## [0.1.0] - 2026-12-16

Initial public preview release. The API may change before a stable 1.0 release.

- Secure random token generation and Base64URL encoding.
- Password hashing, verification, and rehash checks.
- Session-backed CSRF token storage with a pluggable store contract.
- HMAC signing and verification.
- Immutable HTTP security header and cookie option builders.
- PHP 8.1+ support with no runtime third-party dependencies.
