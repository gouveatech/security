<?php

declare(strict_types=1);

namespace GouveaTech\Security\Http\Cors;

use GouveaTech\Security\Http\Origin;
use InvalidArgumentException;

/**
 * Validated CORS configuration. Origins are matched exactly; there are no patterns, no subdomain wildcards and
 * no reflection of arbitrary origins. The "*" origin is available only through allowAnyOrigin(), never with
 * credentials. Insecure or ambiguous settings are refused when the policy is built.
 */
final class CorsPolicy
{
    public const MAX_AGE_LIMIT = 86400;

    /** Response headers browsers always expose; listing them as exposed is redundant. */
    private const SAFELISTED_RESPONSE_HEADERS = ['cache-control', 'content-language', 'content-length', 'content-type', 'expires', 'last-modified', 'pragma'];

    /** @var list<string> */
    public readonly array $allowedOrigins;
    /** @var list<string> */
    public readonly array $allowedMethods;
    /** @var list<string> lower case */
    public readonly array $allowedHeaders;
    /** @var list<string> */
    public readonly array $exposedHeaders;

    /**
     * @param list<string> $allowedOrigins exact origins, "scheme://host[:port]" in lower case, without the default port
     * @param list<string> $allowedMethods upper-case methods a cross-origin request may use
     * @param list<string> $allowedHeaders request headers a cross-origin request may send
     * @param list<string> $exposedHeaders response headers a cross-origin script may read
     * @param int|null $maxAge seconds a browser may cache a preflight result (0 to 86400), or null for the browser default
     */
    public function __construct(
        array $allowedOrigins,
        array $allowedMethods = ['GET', 'HEAD', 'POST'],
        array $allowedHeaders = [],
        array $exposedHeaders = [],
        public readonly bool $allowCredentials = false,
        public readonly ?int $maxAge = null,
        public readonly bool $anyOrigin = false,
    ) {
        if ($anyOrigin && $allowCredentials) {
            throw new InvalidArgumentException('A CORS policy cannot allow any origin together with credentials.');
        }
        if ($anyOrigin && $allowedOrigins !== []) {
            throw new InvalidArgumentException('A CORS policy that allows any origin takes no origin list.');
        }
        if (!$anyOrigin && $allowedOrigins === []) {
            throw new InvalidArgumentException('A CORS policy needs at least one allowed origin.');
        }

        $origins = [];
        foreach ($allowedOrigins as $origin) {
            if ($origin === '*' || $origin === 'null' || str_contains($origin, '*')) {
                throw new InvalidArgumentException('CORS origins must be exact; use allowAnyOrigin() for a public, credential-free API.');
            }
            if (!Origin::isCanonical($origin)) {
                throw new InvalidArgumentException('CORS origins must be exact "scheme://host[:port]" values in lower case, without a path or the default port.');
            }
            $origins[$origin] = $origin;
        }
        $this->allowedOrigins = array_values($origins);

        $methods = [];
        foreach ($allowedMethods as $method) {
            if (preg_match('/\A[A-Z]{1,16}\z/D', $method) !== 1) {
                throw new InvalidArgumentException('CORS methods must be upper-case HTTP method names.');
            }
            if (in_array($method, ['CONNECT', 'TRACE', 'TRACK'], true)) {
                throw new InvalidArgumentException('CONNECT, TRACE and TRACK cannot be allowed for cross-origin requests.');
            }
            $methods[$method] = $method;
        }
        if ($methods === []) {
            throw new InvalidArgumentException('A CORS policy needs at least one allowed method.');
        }
        $this->allowedMethods = array_values($methods);

        $this->allowedHeaders = self::headerList($allowedHeaders, 'allowed', true);
        $exposed = self::headerList($exposedHeaders, 'exposed', false);
        foreach ($exposed as $header) {
            if (in_array(strtolower($header), ['set-cookie', 'set-cookie2'], true)) {
                throw new InvalidArgumentException('Set-Cookie can never be exposed to cross-origin scripts.');
            }
        }
        $this->exposedHeaders = array_values(array_filter(
            $exposed,
            static fn (string $header): bool => !in_array(strtolower($header), self::SAFELISTED_RESPONSE_HEADERS, true),
        ));

        if ($maxAge !== null && ($maxAge < 0 || $maxAge > self::MAX_AGE_LIMIT)) {
            throw new InvalidArgumentException('The CORS Max-Age must be between 0 and 86400 seconds.');
        }
    }

    /**
     * A public API readable from any origin, without cookies or HTTP authentication ("Access-Control-Allow-Origin: *").
     *
     * @param list<string> $allowedMethods
     * @param list<string> $allowedHeaders
     * @param list<string> $exposedHeaders
     */
    public static function allowAnyOrigin(
        array $allowedMethods = ['GET', 'HEAD'],
        array $allowedHeaders = [],
        array $exposedHeaders = [],
        ?int $maxAge = null,
    ): self {
        return new self([], $allowedMethods, $allowedHeaders, $exposedHeaders, false, $maxAge, true);
    }

    public function allowsOrigin(string $origin): bool
    {
        return Origin::isCanonical($origin)
            && ($this->anyOrigin || in_array($origin, $this->allowedOrigins, true));
    }

    public function allowsMethod(string $method): bool
    {
        return in_array($method, $this->allowedMethods, true);
    }

    public function allowsHeader(string $header): bool
    {
        return in_array(strtolower($header), $this->allowedHeaders, true);
    }

    /**
     * @param list<mixed> $headers
     * @return list<string>
     */
    private static function headerList(array $headers, string $kind, bool $lowerCase): array
    {
        $list = [];
        foreach ($headers as $header) {
            if (!is_string($header) || preg_match('/\A[A-Za-z0-9!#$%&\'*+.^_`|~-]{1,64}\z/D', $header) !== 1) {
                throw new InvalidArgumentException('CORS ' . $kind . ' headers must be valid HTTP header names.');
            }
            if (str_contains($header, '*')) {
                throw new InvalidArgumentException('CORS ' . $kind . ' headers must be listed explicitly, without "*".');
            }
            $key = strtolower($header);
            $list[$key] = $lowerCase ? $key : $header;
        }

        return array_values($list);
    }
}
