# Architecture

`gouveatech/security` is a set of independent primitives. Nothing is global or static apart from pure helpers;
every object receives its collaborators in its constructor. PSR packages are only needed by the classes that
name them.

| Namespace | Classes | Needs |
|---|---|---|
| `Token` | `TokenGenerator` | PHP |
| `Password` | `PasswordHasher` | PHP |
| `Crypto` | `Hmac`, `Base64Url` | `ext-hash` |
| `Csrf` | `CsrfProtector`, `CsrfTokenStoreInterface`, `NativeSessionCsrfTokenStore` | PHP (`ext-session` for the native store) |
| `Clock` | `ClockInterface`, `SystemClock` | PHP |
| `Http` | `SecurityHeaders`, `CookieOptions`, `Origin` | PHP |
| `Http\Csrf` | `CsrfMiddleware`, `CsrfOptions`, `CsrfFailureReason` | PSR-7, PSR-15, PSR-17 response factory |
| `Http\Cors` | `CorsMiddleware`, `CorsPolicy` | PSR-7, PSR-15, PSR-17 response factory |
| `SignedUrl` | `UrlSigner`, `SigningKey`, `SigningKeyring`, `VerificationStatus` | `ext-hash` (PSR-7 only for `verifyRequest()`) |

## CSRF

```
request ──► CsrfMiddleware::check()
              ├─ safe method? ── override field/header present ──► refuse (MethodOverrideOnSafeMethod)
              │                └─ otherwise ──► pass (no token, no session opened)
              ├─ Sec-Fetch-Site cross-site ──► refuse
              ├─ Origin check (optional)  ──► refuse if untrusted
              ├─ token in query           ──► refuse
              ├─ collect: header, form field, JSON field (raw-body duplicate scan first)
              ├─ none / repeated / non-string / different ──► refuse
              └─ CsrfProtector::verify(token) (constant time, not consumed)
```

The protector is resolved per request through a callable, so its token store can be the request session
(`gouveatech/session` `SessionCsrfTokenStore`, native or distributed). Safe requests never resolve it, so they
never open a session. Place `CsrfMiddleware` after the session middleware and after any method-override
middleware.

`RequestBody` (internal) reads at most `maxInspectedBodyBytes` from a seekable body and restores the stream
position. It mirrors PHP's name handling for urlencoded bodies (leading spaces dropped, `.` and space turned into
`_`, `name[...]` filed under `name`) and lists the top-level keys of a JSON object, duplicates included, before
`json_decode()` discards them. When raw urlencoded or JSON bytes are available, those bytes decide the token;
conflicting parsed data is refused instead of being accepted as a fallback. A duplicate or comma-joined
`Content-Type` is ambiguous and refused. Non-seekable and over-limit bodies still rely on the parsed body.

## CORS

`CorsPolicy` validates the configuration once; `CorsMiddleware` only compares strings. A preflight is an
`OPTIONS` request with `Origin` and `Access-Control-Request-Method`; it is answered without calling the handler.
Other requests always reach the handler, and the response gets CORS headers only for an allowed origin. Inner
CORS headers are removed first so the policy is the only source of truth.

## Signed URLs

```
signature = HMAC-SHA256(key, "GT-SIGNED-URL-v1\n" method \n origin-or-empty \n path \n sorted-query \n
                             purpose \n tenant-or-empty \n expiry \n key-id \n host-bound-flag)
URL       = original + gt_exp + gt_kid [+ gt_h=1] + gt_sig
```

All fields are validated printable ASCII without line breaks, so the layout is unambiguous. The query is the
list of raw `name=value` pairs, sorted by byte value, excluding the `gt_` parameters. Verification parses the
URL with the same canonical rules, looks up the key by identifier, compares the signature with
`hash_equals()`, and only then checks the expiry against the injected clock.

`SigningKey` keeps its secret outside exported object properties, so PHP's `var_export()` representation does not
include key material. This does not protect against arbitrary reflection, process-memory inspection or a compromised
runtime; keys still belong in protected application configuration.

## Design decisions

- **License release v0.2.0.** The source-available distribution terms change commercial redistribution rights, so this is a new minor release even though the PHP API and runtime behavior remain unchanged. Existing consumers constrained to `^0.1.0` continue using the earlier MIT release; packages adopting v0.2.0 must update their Composer constraints.
- **No new runtime dependency.** PSR interfaces are suggested, not required, so the primitives keep working in
  projects without PSR-7.
- **Reasons are enums, responses are generic.** `CsrfFailureReason` and `VerificationStatus` serve logs and
  metrics; the default responses reveal nothing about which check failed.
- **No single-use promise.** Neither CSRF tokens nor signed URLs are consumed, because that needs a shared store
  with atomic consumption, which belongs to the application.
