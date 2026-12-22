<?php

declare(strict_types=1);

namespace GouveaTech\Security\Http\Cors;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * PSR-15 CORS middleware.
 *
 * - Preflight (OPTIONS with Origin and Access-Control-Request-Method): answered here, never passed on. An
 *   allowed origin, method and header list gets 204 with the CORS headers; anything else gets 403 without them.
 * - Other requests from an allowed origin: passed on, and the response gets the CORS headers.
 * - Requests from other, malformed or repeated origins: passed on without CORS headers, so the browser keeps
 *   the response from the calling script. CORS only controls what scripts can read; it does not authorize
 *   the request, so state-changing endpoints still need authentication and CSRF protection.
 *
 * Responses always get "Vary: Origin" unless the policy allows any origin, so shared caches never serve one
 * origin's CORS headers to another. CORS headers set by inner handlers are replaced.
 */
final class CorsMiddleware implements MiddlewareInterface
{
    private const CORS_HEADERS = [
        'Access-Control-Allow-Origin',
        'Access-Control-Allow-Credentials',
        'Access-Control-Allow-Methods',
        'Access-Control-Allow-Headers',
        'Access-Control-Expose-Headers',
        'Access-Control-Max-Age',
    ];

    public function __construct(
        private readonly CorsPolicy $policy,
        private readonly ResponseFactoryInterface $responses,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $origin = $this->origin($request);
        if (strtoupper($request->getMethod()) === 'OPTIONS' && $request->hasHeader('Access-Control-Request-Method') && $request->hasHeader('Origin')) {
            return $this->preflight($request, $origin);
        }

        $response = self::withoutCorsHeaders($handler->handle($request));
        if ($origin !== null && $this->policy->allowsOrigin($origin)) {
            $response = $this->withOriginHeaders($response, $origin);
            if ($this->policy->exposedHeaders !== []) {
                $response = $response->withHeader('Access-Control-Expose-Headers', implode(', ', $this->policy->exposedHeaders));
            }
        }

        return $this->withVary($response, ['Origin']);
    }

    private function preflight(ServerRequestInterface $request, ?string $origin): ResponseInterface
    {
        $vary = ['Origin', 'Access-Control-Request-Method', 'Access-Control-Request-Headers'];
        $methods = $request->getHeader('Access-Control-Request-Method');
        $method = count($methods) === 1 ? $methods[0] : '';
        $headers = self::requestedHeaders($request);
        if ($origin === null
            || !$this->policy->allowsOrigin($origin)
            || preg_match('/\A[A-Z]{1,16}\z/D', $method) !== 1
            || !$this->policy->allowsMethod($method)
            || $headers === null
        ) {
            return $this->denied($vary);
        }
        foreach ($headers as $header) {
            if (!$this->policy->allowsHeader($header)) {
                return $this->denied($vary);
            }
        }

        $response = $this->withOriginHeaders($this->responses->createResponse(204), $origin)
            ->withHeader('Access-Control-Allow-Methods', implode(', ', $this->policy->allowedMethods));
        if ($headers !== []) {
            $response = $response->withHeader('Access-Control-Allow-Headers', implode(', ', $headers));
        }
        if ($this->policy->maxAge !== null) {
            $response = $response->withHeader('Access-Control-Max-Age', (string) $this->policy->maxAge);
        }

        return $this->withVary($response, $vary);
    }

    /** The single, syntactically valid Origin header, or null. */
    private function origin(ServerRequestInterface $request): ?string
    {
        $values = $request->getHeader('Origin');

        return count($values) === 1 && !str_contains($values[0], ',') ? $values[0] : null;
    }

    /**
     * Lower-case header names of Access-Control-Request-Headers, or null when the list is malformed.
     *
     * @return list<string>|null
     */
    private static function requestedHeaders(ServerRequestInterface $request): ?array
    {
        $line = trim($request->getHeaderLine('Access-Control-Request-Headers'));
        if ($line === '') {
            return [];
        }
        if (strlen($line) > 4096) {
            return null;
        }
        $headers = [];
        foreach (explode(',', $line) as $name) {
            $name = strtolower(trim($name));
            if (preg_match('/\A[a-z0-9!#$%&\'*+.^_`|~-]{1,64}\z/D', $name) !== 1) {
                return null;
            }
            $headers[$name] = $name;
        }

        return array_values($headers);
    }

    private function withOriginHeaders(ResponseInterface $response, string $origin): ResponseInterface
    {
        $response = $response->withHeader('Access-Control-Allow-Origin', $this->policy->anyOrigin ? '*' : $origin);

        return $this->policy->allowCredentials
            ? $response->withHeader('Access-Control-Allow-Credentials', 'true')
            : $response;
    }

    /** @param list<string> $vary */
    private function denied(array $vary): ResponseInterface
    {
        return $this->withVary(
            $this->responses->createResponse(403)->withHeader('Cache-Control', 'no-store'),
            $vary,
        );
    }

    /** @param list<string> $fields */
    private function withVary(ResponseInterface $response, array $fields): ResponseInterface
    {
        if ($this->policy->anyOrigin) {
            return $response;
        }
        $present = [];
        foreach ($response->getHeader('Vary') as $line) {
            foreach (explode(',', $line) as $field) {
                $field = trim($field);
                if ($field === '*') {
                    return $response;
                }
                if ($field !== '') {
                    $present[strtolower($field)] = $field;
                }
            }
        }
        foreach ($fields as $field) {
            $present[strtolower($field)] ??= $field;
        }

        return $response->withHeader('Vary', implode(', ', array_values($present)));
    }

    private static function withoutCorsHeaders(ResponseInterface $response): ResponseInterface
    {
        foreach (self::CORS_HEADERS as $header) {
            $response = $response->withoutHeader($header);
        }

        return $response;
    }
}
