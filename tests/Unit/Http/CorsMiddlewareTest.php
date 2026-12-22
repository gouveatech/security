<?php

declare(strict_types=1);

namespace GouveaTech\Security\Tests\Unit\Http;

use GouveaTech\Security\Http\Cors\CorsMiddleware;
use GouveaTech\Security\Http\Cors\CorsPolicy;
use GouveaTech\Security\Tests\Support\RecordingHandler;
use InvalidArgumentException;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final class CorsMiddlewareTest extends TestCase
{
    private const APP = 'https://app.example.test';

    private Psr17Factory $psr17;

    protected function setUp(): void
    {
        $this->psr17 = new Psr17Factory();
    }

    public function testAllowedOriginGetsItsOwnOriginBackWithCredentialsAndExposedHeaders(): void
    {
        $response = $this->send($this->policy(), $this->request('GET', self::APP));

        self::assertSame(self::APP, $response->getHeaderLine('Access-Control-Allow-Origin'));
        self::assertSame('true', $response->getHeaderLine('Access-Control-Allow-Credentials'));
        self::assertSame('X-Request-Id', $response->getHeaderLine('Access-Control-Expose-Headers'));
        self::assertSame('Origin', $response->getHeaderLine('Vary'));
    }

    public function testOtherMalformedOrRepeatedOriginsAreNeverReflected(): void
    {
        $origins = [
            'https://evil.example.test',
            'https://app.example.test.evil.test',
            'https://evilapp.example.test',
            'http://app.example.test',
            'https://app.example.test:8443',
            'https://APP.example.test',
            'https://app.example.test/',
            'https://app.example.test/path',
            'null',
            '*',
            '',
            'https://app.example.test, https://evil.example.test',
            "https://app.example.test\r\nX-Injected: 1",
            'https://user@app.example.test',
        ];
        foreach ($origins as $origin) {
            $handler = new RecordingHandler();
            $request = $this->psr17->createServerRequest('GET', '/api');
            try {
                $request = $request->withHeader('Origin', $origin);
            } catch (InvalidArgumentException) {
                // The PSR-7 implementation refuses header injection on its own.
                continue;
            }
            $response = (new CorsMiddleware($this->policy(), $this->psr17))->process($request, $handler);
            self::assertSame(1, $handler->calls, 'Disallowed origins still reach the handler; the browser blocks the read.');
            self::assertFalse($response->hasHeader('Access-Control-Allow-Origin'), $origin);
            self::assertFalse($response->hasHeader('Access-Control-Allow-Credentials'), $origin);
            self::assertSame('Origin', $response->getHeaderLine('Vary'));
        }

        $repeated = $this->psr17->createServerRequest('GET', '/api')->withHeader('Origin', [self::APP, self::APP]);
        self::assertFalse($this->send($this->policy(), $repeated)->hasHeader('Access-Control-Allow-Origin'));
    }

    public function testRequestsWithoutOriginGetVaryButNoCorsHeaders(): void
    {
        $response = $this->send($this->policy(), $this->psr17->createServerRequest('GET', '/api'));

        self::assertFalse($response->hasHeader('Access-Control-Allow-Origin'));
        self::assertSame('Origin', $response->getHeaderLine('Vary'));
    }

    public function testCorsHeadersFromInnerHandlersAreReplacedAndVaryIsMerged(): void
    {
        $inner = new Response(200, [
            'Access-Control-Allow-Origin' => '*',
            'Access-Control-Allow-Credentials' => 'true',
            'Vary' => 'Accept-Encoding, origin',
        ]);
        $response = (new CorsMiddleware($this->policy(), $this->psr17))
            ->process($this->request('GET', 'https://evil.example.test'), new RecordingHandler($inner));

        self::assertFalse($response->hasHeader('Access-Control-Allow-Origin'));
        self::assertFalse($response->hasHeader('Access-Control-Allow-Credentials'));
        self::assertSame('Accept-Encoding, origin', $response->getHeaderLine('Vary'));

        $star = new Response(200, ['Vary' => '*']);
        $kept = (new CorsMiddleware($this->policy(), $this->psr17))->process($this->request('GET', self::APP), new RecordingHandler($star));
        self::assertSame('*', $kept->getHeaderLine('Vary'));
    }

    public function testAllowedPreflightIsAnsweredWithoutReachingTheHandler(): void
    {
        $handler = new RecordingHandler();
        $request = $this->request('OPTIONS', self::APP)
            ->withHeader('Access-Control-Request-Method', 'PUT')
            ->withHeader('Access-Control-Request-Headers', 'Content-Type, x-csrf-token');
        $response = (new CorsMiddleware($this->policy(), $this->psr17))->process($request, $handler);

        self::assertSame(0, $handler->calls);
        self::assertSame(204, $response->getStatusCode());
        self::assertSame(self::APP, $response->getHeaderLine('Access-Control-Allow-Origin'));
        self::assertSame('true', $response->getHeaderLine('Access-Control-Allow-Credentials'));
        self::assertSame('GET, POST, PUT', $response->getHeaderLine('Access-Control-Allow-Methods'));
        self::assertSame('content-type, x-csrf-token', $response->getHeaderLine('Access-Control-Allow-Headers'));
        self::assertSame('600', $response->getHeaderLine('Access-Control-Max-Age'));
        self::assertSame('Origin, Access-Control-Request-Method, Access-Control-Request-Headers', $response->getHeaderLine('Vary'));
    }

    /** @return iterable<string, array{string, string, string}> */
    public static function deniedPreflights(): iterable
    {
        yield 'unknown origin' => ['https://evil.example.test', 'PUT', ''];
        yield 'null origin' => ['null', 'PUT', ''];
        yield 'method not allowed' => [self::APP, 'DELETE', ''];
        yield 'lower-case method' => [self::APP, 'put', ''];
        yield 'header not allowed' => [self::APP, 'PUT', 'Authorization'];
        yield 'one of several headers not allowed' => [self::APP, 'PUT', 'content-type, x-admin'];
        yield 'malformed header list' => [self::APP, 'PUT', 'content-type,,'];
        yield 'header with space' => [self::APP, 'PUT', 'content type'];
    }

    #[DataProvider('deniedPreflights')]
    public function testDisallowedPreflightIsRefusedWithoutCorsHeaders(string $origin, string $method, string $headers): void
    {
        $handler = new RecordingHandler();
        $request = $this->request('OPTIONS', $origin)->withHeader('Access-Control-Request-Method', $method);
        if ($headers !== '') {
            $request = $request->withHeader('Access-Control-Request-Headers', $headers);
        }
        $response = (new CorsMiddleware($this->policy(), $this->psr17))->process($request, $handler);

        self::assertSame(0, $handler->calls);
        self::assertSame(403, $response->getStatusCode());
        self::assertFalse($response->hasHeader('Access-Control-Allow-Origin'));
        self::assertFalse($response->hasHeader('Access-Control-Allow-Methods'));
        self::assertStringContainsString('Origin', $response->getHeaderLine('Vary'));
    }

    public function testConflictingPreflightMethodsAreRefused(): void
    {
        $request = $this->request('OPTIONS', self::APP)->withHeader('Access-Control-Request-Method', ['PUT', 'GET']);
        self::assertSame(403, $this->send($this->policy(), $request)->getStatusCode());
    }

    public function testPlainOptionsRequestsReachTheHandler(): void
    {
        $handler = new RecordingHandler();
        (new CorsMiddleware($this->policy(), $this->psr17))->process($this->request('OPTIONS', self::APP), $handler);
        self::assertSame(1, $handler->calls);
    }

    public function testPublicPolicyAnswersWithAStarAndNeverWithCredentials(): void
    {
        $policy = CorsPolicy::allowAnyOrigin(['GET'], ['x-api-version'], ['ETag']);
        $response = $this->send($policy, $this->request('GET', 'https://anyone.example.test'));

        self::assertSame('*', $response->getHeaderLine('Access-Control-Allow-Origin'));
        self::assertFalse($response->hasHeader('Access-Control-Allow-Credentials'));
        self::assertFalse($response->hasHeader('Vary'));

        $preflight = $this->request('OPTIONS', 'https://anyone.example.test')->withHeader('Access-Control-Request-Method', 'GET');
        $answer = $this->send($policy, $preflight);
        self::assertSame(204, $answer->getStatusCode());
        self::assertSame('*', $answer->getHeaderLine('Access-Control-Allow-Origin'));
        self::assertFalse($answer->hasHeader('Access-Control-Max-Age'));

        self::assertFalse($this->send($policy, $this->request('GET', 'null'))->hasHeader('Access-Control-Allow-Origin'));
    }

    /** @return iterable<string, array{callable(): CorsPolicy}> */
    public static function insecurePolicies(): iterable
    {
        yield 'any origin with credentials' => [static fn (): CorsPolicy => new CorsPolicy([], allowCredentials: true, anyOrigin: true)];
        yield 'star in the list' => [static fn (): CorsPolicy => new CorsPolicy(['*'])];
        yield 'subdomain wildcard' => [static fn (): CorsPolicy => new CorsPolicy(['https://*.example.test'])];
        yield 'null origin' => [static fn (): CorsPolicy => new CorsPolicy(['null'])];
        yield 'origin with path' => [static fn (): CorsPolicy => new CorsPolicy(['https://app.example.test/'])];
        yield 'upper-case origin' => [static fn (): CorsPolicy => new CorsPolicy(['https://App.example.test'])];
        yield 'malformed IPv6 origin' => [static fn (): CorsPolicy => new CorsPolicy(['https://[::::]'])];
        yield 'default port' => [static fn (): CorsPolicy => new CorsPolicy(['https://app.example.test:443'])];
        yield 'other scheme' => [static fn (): CorsPolicy => new CorsPolicy(['ftp://app.example.test'])];
        yield 'empty list' => [static fn (): CorsPolicy => new CorsPolicy([])];
        yield 'any origin with a list' => [static fn (): CorsPolicy => new CorsPolicy([self::APP], anyOrigin: true)];
        yield 'trace' => [static fn (): CorsPolicy => new CorsPolicy([self::APP], ['TRACE'])];
        yield 'no methods' => [static fn (): CorsPolicy => new CorsPolicy([self::APP], [])];
        yield 'header wildcard' => [static fn (): CorsPolicy => new CorsPolicy([self::APP], allowedHeaders: ['*'])];
        yield 'header with space' => [static fn (): CorsPolicy => new CorsPolicy([self::APP], allowedHeaders: ['x header'])];
        yield 'exposed set-cookie' => [static fn (): CorsPolicy => new CorsPolicy([self::APP], exposedHeaders: ['Set-Cookie'])];
        yield 'negative max-age' => [static fn (): CorsPolicy => new CorsPolicy([self::APP], maxAge: -1)];
        yield 'huge max-age' => [static fn (): CorsPolicy => new CorsPolicy([self::APP], maxAge: 86401)];
    }

    #[DataProvider('insecurePolicies')]
    public function testInsecureOrAmbiguousPoliciesAreRefused(callable $factory): void
    {
        $this->expectException(InvalidArgumentException::class);
        $factory();
    }

    public function testSafelistedResponseHeadersAreNotListedAsExposed(): void
    {
        $policy = new CorsPolicy([self::APP], exposedHeaders: ['Content-Type', 'X-Total-Count']);
        self::assertSame(['X-Total-Count'], $policy->exposedHeaders);
    }

    public function testCanonicalIpv6OriginIsAccepted(): void
    {
        $policy = new CorsPolicy(['https://[2001:db8::1]']);

        self::assertTrue($policy->allowsOrigin('https://[2001:db8::1]'));
    }

    private function policy(): CorsPolicy
    {
        return new CorsPolicy(
            [self::APP, 'https://admin.example.test'],
            ['GET', 'POST', 'PUT'],
            ['Content-Type', 'X-CSRF-Token'],
            ['X-Request-Id'],
            allowCredentials: true,
            maxAge: 600,
        );
    }

    private function request(string $method, string $origin): ServerRequestInterface
    {
        return $this->psr17->createServerRequest($method, '/api')->withHeader('Origin', $origin);
    }

    private function send(CorsPolicy $policy, ServerRequestInterface $request): ResponseInterface
    {
        return (new CorsMiddleware($policy, $this->psr17))->process($request, new RecordingHandler());
    }
}
