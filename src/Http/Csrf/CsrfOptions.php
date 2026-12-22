<?php

declare(strict_types=1);

namespace GouveaTech\Security\Http\Csrf;

use GouveaTech\Security\Http\Origin;
use InvalidArgumentException;

/**
 * Settings of CsrfMiddleware. The defaults match the GouveaTech Form Builder: form field "_token", method
 * override field "_method", header "X-CSRF-Token".
 */
final class CsrfOptions
{
    public const DEFAULT_HEADER = 'X-CSRF-Token';
    public const DEFAULT_FIELD = '_token';
    public const DEFAULT_METHOD_OVERRIDE_FIELD = '_method';
    public const DEFAULT_MAX_INSPECTED_BODY_BYTES = 1_048_576;
    public const MAX_INSPECTED_BODY_BYTES = 16_777_216;

    /** Headers commonly used to override the HTTP method; any of them on a safe method is refused. */
    public const METHOD_OVERRIDE_HEADERS = ['X-HTTP-Method-Override', 'X-HTTP-Method', 'X-Method-Override'];

    /** @var list<string> */
    public readonly array $safeMethods;

    /** @var list<string> */
    public readonly array $trustedOrigins;

    /**
     * @param list<string> $safeMethods methods that never change state; every other method needs a token
     * @param list<string> $trustedOrigins exact origins ("https://app.example") accepted in the Origin header
     *        when $checkOrigin is enabled, in addition to the request's own origin
     */
    public function __construct(
        public readonly string $headerName = self::DEFAULT_HEADER,
        public readonly string $formField = self::DEFAULT_FIELD,
        public readonly string $jsonField = self::DEFAULT_FIELD,
        public readonly bool $acceptJson = true,
        public readonly string $methodOverrideField = self::DEFAULT_METHOD_OVERRIDE_FIELD,
        array $safeMethods = ['GET', 'HEAD', 'OPTIONS'],
        public readonly bool $rejectCrossSiteFetch = true,
        public readonly bool $checkOrigin = false,
        array $trustedOrigins = [],
        public readonly int $maxInspectedBodyBytes = self::DEFAULT_MAX_INSPECTED_BODY_BYTES,
    ) {
        if (preg_match('/\A[A-Za-z0-9-]{1,64}\z/D', $headerName) !== 1) {
            throw new InvalidArgumentException('The CSRF header name is invalid.');
        }
        foreach ([$formField, $jsonField, $methodOverrideField] as $field) {
            // PHP turns dots and spaces of field names into underscores, so they are not allowed here.
            if (preg_match('/\A[A-Za-z_][A-Za-z0-9_-]{0,63}\z/D', $field) !== 1) {
                throw new InvalidArgumentException('A CSRF field name is invalid.');
            }
        }
        if ($formField === $methodOverrideField || $jsonField === $methodOverrideField) {
            throw new InvalidArgumentException('The CSRF token field and the method override field must differ.');
        }

        $methods = [];
        foreach ($safeMethods as $method) {
            if (preg_match('/\A[A-Z]{1,16}\z/D', $method) !== 1) {
                throw new InvalidArgumentException('Safe methods must be upper-case HTTP method names.');
            }
            if (!in_array($method, ['GET', 'HEAD', 'OPTIONS', 'TRACE'], true)) {
                throw new InvalidArgumentException('Only GET, HEAD, OPTIONS and TRACE can be declared safe.');
            }
            $methods[$method] = $method;
        }
        $this->safeMethods = array_values($methods);

        $origins = [];
        foreach ($trustedOrigins as $origin) {
            if (!Origin::isCanonical($origin)) {
                throw new InvalidArgumentException('Trusted origins must be exact "scheme://host[:port]" values in lower case.');
            }
            $origins[$origin] = $origin;
        }
        if ($origins !== [] && !$checkOrigin) {
            throw new InvalidArgumentException('Trusted origins are only used when the Origin check is enabled.');
        }
        $this->trustedOrigins = array_values($origins);

        if ($maxInspectedBodyBytes < 1024 || $maxInspectedBodyBytes > self::MAX_INSPECTED_BODY_BYTES) {
            throw new InvalidArgumentException('The inspected body limit must be between 1 KiB and 16 MiB.');
        }
    }
}
