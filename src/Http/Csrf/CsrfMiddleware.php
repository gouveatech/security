<?php

declare(strict_types=1);

namespace GouveaTech\Security\Http\Csrf;

use Closure;
use GouveaTech\Security\Csrf\CsrfProtector;
use GouveaTech\Security\Http\Origin;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Throwable;

/**
 * PSR-15 CSRF protection for every method that is not declared safe.
 *
 * The token is read from exactly these places: the header (default "X-CSRF-Token"), the parsed form field
 * (default "_token") and, for JSON requests, the top-level JSON field (default "_token"). A request is refused
 * when the token is missing, invalid or expired; repeated within one source or not a single string; different
 * between sources; or present in the query string. Safe methods never need a token, but a safe method that
 * carries a method override ("_method" field or an override header) is refused, because a later override layer
 * could turn it into a state-changing request without CSRF validation.
 *
 * The token is validated with CsrfProtector::verify(), which compares in constant time and does not consume the
 * token: this is CSRF protection, not idempotency or replay protection.
 *
 * Limits of duplicate detection: duplicates are found by reading the raw body when it is seekable and at most
 * CsrfOptions::$maxInspectedBodyBytes long, for urlencoded forms and JSON. For multipart bodies, non-seekable
 * streams, or larger bodies, the only view is the parsed body, where PHP keeps the last duplicate; such a
 * duplicate still has to be a valid token to pass.
 */
final class CsrfMiddleware implements MiddlewareInterface
{
    /** @var Closure(ServerRequestInterface): CsrfProtector */
    private readonly Closure $protector;

    /** @var (Closure(ServerRequestInterface, CsrfFailureReason): ResponseInterface)|null */
    private readonly ?Closure $onFailure;

    /**
     * @param CsrfProtector|callable(ServerRequestInterface): CsrfProtector $protector a protector, or a
     *        resolver called per protected request (for example to bind the token store to the request session)
     * @param (callable(ServerRequestInterface, CsrfFailureReason): ResponseInterface)|null $onFailure custom
     *        refusal response; the default is a generic 403 that is never cached
     */
    public function __construct(
        CsrfProtector|callable $protector,
        private readonly ResponseFactoryInterface $responses,
        private readonly CsrfOptions $options = new CsrfOptions(),
        ?callable $onFailure = null,
    ) {
        $this->protector = $protector instanceof CsrfProtector
            ? static fn (): CsrfProtector => $protector
            : Closure::fromCallable($protector);
        $this->onFailure = $onFailure === null ? null : Closure::fromCallable($onFailure);
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $failure = $this->check($request);

        return $failure === null ? $handler->handle($request) : $this->refuse($request, $failure);
    }

    /** Return why the request must be refused, or null when it may proceed. */
    public function check(ServerRequestInterface $request): ?CsrfFailureReason
    {
        $method = strtoupper($request->getMethod());
        $body = new RequestBody($request, $this->options->maxInspectedBodyBytes);
        if ($body->hasAmbiguousMediaType()) {
            return CsrfFailureReason::Ambiguous;
        }

        if (in_array($method, $this->options->safeMethods, true)) {
            return $this->carriesMethodOverride($request, $body) ? CsrfFailureReason::MethodOverrideOnSafeMethod : null;
        }

        if ($this->options->rejectCrossSiteFetch && $this->isCrossSite($request)) {
            return CsrfFailureReason::CrossSite;
        }
        if ($this->options->checkOrigin && !$this->originIsTrusted($request)) {
            return CsrfFailureReason::UntrustedOrigin;
        }

        $fields = array_unique([$this->options->formField, $this->options->jsonField]);
        foreach ($fields as $field) {
            if (array_key_exists($field, $request->getQueryParams())
                || RequestBody::countUrlEncoded($request->getUri()->getQuery(), $field) > 0
            ) {
                return CsrfFailureReason::TokenInQuery;
            }
        }

        $candidates = [];
        $header = $request->getHeader($this->options->headerName);
        if (count($header) > 1 || (isset($header[0]) && str_contains($header[0], ','))) {
            return CsrfFailureReason::Ambiguous;
        }
        if (isset($header[0])) {
            $candidates[] = $header[0];
        }

        $form = $this->formToken($request, $body);
        if ($form instanceof CsrfFailureReason) {
            return $form;
        }
        if ($form !== null) {
            $candidates[] = $form;
        }

        if ($this->options->acceptJson && $body->isJson()) {
            $json = $this->jsonToken($request, $body);
            if ($json instanceof CsrfFailureReason) {
                return $json;
            }
            if ($json !== null) {
                $candidates[] = $json;
            }
        }

        $distinct = array_values(array_unique($candidates));
        if ($distinct === []) {
            return CsrfFailureReason::Missing;
        }
        if (count($distinct) > 1) {
            return CsrfFailureReason::Conflicting;
        }

        return ($this->protector)($request)->verify($distinct[0]) ? null : CsrfFailureReason::Invalid;
    }

    private function formToken(ServerRequestInterface $request, RequestBody $body): string|CsrfFailureReason|null
    {
        if ($body->isJson()) {
            return null;
        }

        $field = $this->options->formField;
        $parsed = $request->getParsedBody();
        $raw = $body->isUrlEncoded() ? $body->contents() : null;
        if ($raw !== null) {
            $count = RequestBody::countUrlEncoded($raw, $field);
            if ($count > 1) {
                return CsrfFailureReason::Ambiguous;
            }
            $rawToken = $count === 1 ? RequestBody::urlEncodedValue($raw, $field) : null;
            $parsedToken = self::parsedFormToken($parsed, $field);
            if ($parsedToken instanceof CsrfFailureReason) {
                return $parsedToken;
            }
            if ($parsedToken !== null && $parsedToken !== $rawToken) {
                return CsrfFailureReason::Ambiguous;
            }

            return $rawToken;
        }

        return self::parsedFormToken($parsed, $field);
    }

    private static function parsedFormToken(mixed $parsed, string $field): string|CsrfFailureReason|null
    {
        if (is_array($parsed) && array_key_exists($field, $parsed)) {
            return is_string($parsed[$field]) ? $parsed[$field] : CsrfFailureReason::Ambiguous;
        }
        if (is_object($parsed) && property_exists($parsed, $field)) {
            $visible = get_object_vars($parsed);
            if (!array_key_exists($field, $visible)) {
                return CsrfFailureReason::Ambiguous;
            }

            return is_string($visible[$field]) ? $visible[$field] : CsrfFailureReason::Ambiguous;
        }

        return null;
    }

    private function jsonToken(ServerRequestInterface $request, RequestBody $body): string|CsrfFailureReason|null
    {
        $field = $this->options->jsonField;
        $raw = $body->contents();
        if ($raw !== null) {
            $keys = RequestBody::topLevelJsonKeys($raw);
            if ($keys !== null && count(array_keys($keys, $field, true)) > 1) {
                return CsrfFailureReason::Ambiguous;
            }
            try {
                $decoded = json_decode($raw, true, 64, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
            } catch (Throwable) {
                return CsrfFailureReason::Ambiguous;
            }
            if (!is_array($decoded) || array_is_list($decoded) || !array_key_exists($field, $decoded)) {
                return null;
            }

            return is_string($decoded[$field]) ? $decoded[$field] : CsrfFailureReason::Ambiguous;
        }

        $parsed = $request->getParsedBody();
        if (!is_array($parsed) || !array_key_exists($field, $parsed)) {
            return null;
        }

        return is_string($parsed[$field]) ? $parsed[$field] : CsrfFailureReason::Ambiguous;
    }

    private function carriesMethodOverride(ServerRequestInterface $request, RequestBody $body): bool
    {
        foreach (CsrfOptions::METHOD_OVERRIDE_HEADERS as $header) {
            if ($request->hasHeader($header)) {
                return true;
            }
        }
        $field = $this->options->methodOverrideField;
        if (array_key_exists($field, $request->getQueryParams())
            || RequestBody::countUrlEncoded($request->getUri()->getQuery(), $field) > 0
        ) {
            return true;
        }
        $parsed = $request->getParsedBody();
        if (self::parsedBodyHasField($parsed, $field)) {
            return true;
        }
        $raw = $body->isUrlEncoded() ? $body->contents() : null;

        return $raw !== null && RequestBody::countUrlEncoded($raw, $field) > 0;
    }

    private static function parsedBodyHasField(mixed $parsed, string $field): bool
    {
        return (is_array($parsed) && array_key_exists($field, $parsed))
            || (is_object($parsed) && property_exists($parsed, $field));
    }

    private function isCrossSite(ServerRequestInterface $request): bool
    {
        $values = $request->getHeader('Sec-Fetch-Site');
        if ($values === []) {
            return false;
        }

        // Only browsers send this header; anything but one known value is treated as cross-site.
        return count($values) !== 1 || !in_array(strtolower(trim($values[0])), ['same-origin', 'same-site', 'none'], true);
    }

    private function originIsTrusted(ServerRequestInterface $request): bool
    {
        $values = $request->getHeader('Origin');
        if ($values === []) {
            // Non-browser clients and some older browsers send no Origin; the token is still required.
            return true;
        }
        if (count($values) !== 1) {
            return false;
        }
        $origin = $values[0];
        if (!Origin::isCanonical($origin)) {
            return false;
        }

        return $origin === self::requestOrigin($request) || in_array($origin, $this->options->trustedOrigins, true);
    }

    private static function requestOrigin(ServerRequestInterface $request): ?string
    {
        $uri = $request->getUri();
        $scheme = strtolower($uri->getScheme());
        $host = strtolower($uri->getHost());
        if (!in_array($scheme, ['http', 'https'], true) || $host === '') {
            return null;
        }
        $port = $uri->getPort();
        $default = $scheme === 'https' ? 443 : 80;

        return $scheme . '://' . $host . ($port === null || $port === $default ? '' : ':' . $port);
    }

    private function refuse(ServerRequestInterface $request, CsrfFailureReason $reason): ResponseInterface
    {
        if ($this->onFailure !== null) {
            return ($this->onFailure)($request, $reason);
        }

        $response = $this->responses->createResponse(403)
            ->withHeader('Content-Type', 'text/plain; charset=utf-8')
            ->withHeader('Cache-Control', 'no-store');
        $response->getBody()->write('The request could not be verified. Reload the page and try again.');

        return $response;
    }
}
