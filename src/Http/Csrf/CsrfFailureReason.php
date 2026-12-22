<?php

declare(strict_types=1);

namespace GouveaTech\Security\Http\Csrf;

/** Why CsrfMiddleware refused a request; for logs and custom failure responses, never shown to users verbatim. */
enum CsrfFailureReason: string
{
    /** No token in the header, form field or JSON field. */
    case Missing = 'missing';
    /** The token is not one issued by the protector, or it expired. */
    case Invalid = 'invalid';
    /** The token was repeated within one source, or was not a single string (array, number, list header). */
    case Ambiguous = 'ambiguous';
    /** Several sources carried different tokens. */
    case Conflicting = 'conflicting';
    /** A token was sent in the query string, where it leaks through logs, history and Referer. */
    case TokenInQuery = 'token_in_query';
    /** A safe method (GET, HEAD, OPTIONS) carried a method override field or header. */
    case MethodOverrideOnSafeMethod = 'method_override_on_safe_method';
    /** The browser marked the request as cross-site (Sec-Fetch-Site: cross-site). */
    case CrossSite = 'cross_site';
    /** The Origin header is not the request's own origin nor a trusted origin. */
    case UntrustedOrigin = 'untrusted_origin';
}
