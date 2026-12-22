<?php

declare(strict_types=1);

namespace GouveaTech\Security\Tests\Unit\Http;

use GouveaTech\Security\Csrf\CsrfProtector;
use GouveaTech\Security\Http\Csrf\CsrfFailureReason;
use GouveaTech\Security\Http\Csrf\CsrfMiddleware;
use GouveaTech\Security\Http\Csrf\CsrfOptions;
use GouveaTech\Security\Tests\Support\FixedClock;
use GouveaTech\Security\Tests\Support\InMemoryCsrfTokenStore;
use GouveaTech\Security\Tests\Support\RecordingHandler;
use InvalidArgumentException;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\Stream;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamInterface;

final class CsrfMiddlewareTest extends TestCase
{
    private Psr17Factory $psr17;
    private FixedClock $clock;
    private CsrfProtector $protector;
    private string $token;

    protected function setUp(): void
    {
        $this->psr17 = new Psr17Factory();
        $this->clock = new FixedClock();
        $this->protector = new CsrfProtector(new InMemoryCsrfTokenStore(), 600, clock: $this->clock);
        $this->token = $this->protector->issueToken();
    }

    public function testSafeMethodsPassWithoutAToken(): void
    {
        foreach (['GET', 'HEAD', 'OPTIONS'] as $method) {
            $this->assertPasses($this->request($method));
        }
    }

    public function testEveryOtherMethodNeedsAToken(): void
    {
        foreach (['POST', 'PUT', 'PATCH', 'DELETE', 'PURGE', 'post'] as $method) {
            $this->assertRefused(CsrfFailureReason::Missing, $this->request($method));
        }
    }

    public function testTokenIsAcceptedFromTheHeaderTheFormFieldOrTheJsonField(): void
    {
        $this->assertPasses($this->request('POST')->withHeader('X-CSRF-Token', $this->token));
        $this->assertPasses($this->request('PUT')->withParsedBody(['_token' => $this->token, 'name' => 'Synthetic']));
        $this->assertPasses($this->json('PATCH', '{"name":"Synthetic","_token":"' . $this->token . '"}'));
        $this->assertPasses($this->form('DELETE', '_token=' . $this->token));
    }

    public function testInvalidAndExpiredTokensAreRefused(): void
    {
        $this->assertRefused(CsrfFailureReason::Invalid, $this->request('POST')->withHeader('X-CSRF-Token', str_repeat('A', 43)));
        $this->assertRefused(CsrfFailureReason::Invalid, $this->request('POST')->withHeader('X-CSRF-Token', 'short'));
        $this->assertRefused(CsrfFailureReason::Invalid, $this->request('POST')->withHeader('X-CSRF-Token', ''));
        $this->clock->advance(601);
        $this->assertRefused(CsrfFailureReason::Invalid, $this->request('POST')->withHeader('X-CSRF-Token', $this->token));
    }

    public function testRefusalIsAGenericUncachedForbiddenResponse(): void
    {
        $handler = new RecordingHandler();
        $response = $this->middleware()->process($this->request('POST'), $handler);

        self::assertSame(0, $handler->calls);
        self::assertSame(403, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertStringNotContainsString('missing', (string) $response->getBody());
    }

    public function testCustomFailureResponseReceivesTheReason(): void
    {
        $seen = null;
        $middleware = new CsrfMiddleware($this->protector, $this->psr17, new CsrfOptions(), static function (ServerRequestInterface $request, CsrfFailureReason $reason) use (&$seen): Response {
            $seen = $reason;

            return new Response(419);
        });

        self::assertSame(419, $middleware->process($this->request('POST'), new RecordingHandler())->getStatusCode());
        self::assertSame(CsrfFailureReason::Missing, $seen);
    }

    public function testConflictingTokensFromDifferentSourcesAreRefused(): void
    {
        $other = $this->protector->issueToken();
        $this->assertRefused(
            CsrfFailureReason::Conflicting,
            $this->request('POST')->withHeader('X-CSRF-Token', $this->token)->withParsedBody(['_token' => $other]),
        );
        $this->assertRefused(
            CsrfFailureReason::Conflicting,
            $this->json('POST', '{"_token":"' . $other . '"}')->withHeader('X-CSRF-Token', $this->token),
        );
        // The same token in two sources is not ambiguous.
        $this->assertPasses($this->request('POST')->withHeader('X-CSRF-Token', $this->token)->withParsedBody(['_token' => $this->token]));
    }

    public function testRepeatedOrNonStringTokensAreAmbiguous(): void
    {
        $other = $this->protector->issueToken();
        $this->assertRefused(CsrfFailureReason::Ambiguous, $this->request('POST')->withHeader('X-CSRF-Token', [$this->token, $other]));
        $this->assertRefused(CsrfFailureReason::Ambiguous, $this->request('POST')->withHeader('X-CSRF-Token', $this->token . ', ' . $other));
        $this->assertRefused(CsrfFailureReason::Ambiguous, $this->request('POST')->withParsedBody(['_token' => [$this->token]]));
        $this->assertRefused(CsrfFailureReason::Ambiguous, $this->json('POST', '{"_token":["' . $this->token . '"]}'));
        $this->assertRefused(CsrfFailureReason::Ambiguous, $this->json('POST', '{"_token":123}'));
    }

    public function testDuplicateFormFieldsAreFoundInTheRawBodyEvenWhenTheParserKeptOnlyOne(): void
    {
        $other = $this->protector->issueToken();
        $raw = '_token=' . $other . '&name=x&_token=' . $this->token;
        $this->assertRefused(CsrfFailureReason::Ambiguous, $this->form('POST', $raw)->withParsedBody(['_token' => $this->token, 'name' => 'x']));
        foreach (['_token[]=' . $this->token, '_token[a]=' . $this->token, '_token=' . $this->token . '&+_token=' . $other, '_token=' . $this->token . '&%5Ftoken=' . $other] as $variant) {
            $this->assertRefused(CsrfFailureReason::Ambiguous, $this->form('POST', $variant), $variant);
        }
    }

    public function testInspectableUrlEncodedBodyMustAgreeWithTheParsedBody(): void
    {
        $other = $this->protector->issueToken();
        $this->assertRefused(
            CsrfFailureReason::Ambiguous,
            $this->form('POST', '_token=' . $this->token)->withParsedBody(['_token' => $other]),
        );
        $this->assertRefused(
            CsrfFailureReason::Ambiguous,
            $this->form('POST', 'name=synthetic')->withParsedBody(['_token' => $this->token]),
        );
    }

    public function testDuplicateJsonKeysAreFoundBeforeDecodingKeepsTheLastOne(): void
    {
        $other = $this->protector->issueToken();
        $this->assertRefused(CsrfFailureReason::Ambiguous, $this->json('POST', '{"_token":"' . $other . '","_token":"' . $this->token . '"}'));
        $this->assertRefused(CsrfFailureReason::Ambiguous, $this->json('POST', '{"_token":"' . $other . '","_token":"' . $this->token . '"}'));
        // Nested keys and string values that look like the field are not top-level duplicates.
        $this->assertPasses($this->json('POST', '{"meta":{"_token":"x"},"note":"\"_token\":","_token":"' . $this->token . '"}'));
        $this->assertPasses($this->json('POST', "{ \"_token\" :\n\"" . $this->token . '" }', 'application/problem+json'));
    }

    public function testInspectableJsonBodyDoesNotFallBackToDivergentParsedData(): void
    {
        $emptyObject = $this->json('POST', '{}')->withParsedBody(['_token' => $this->token]);
        $this->assertRefused(CsrfFailureReason::Missing, $emptyObject);

        $malformed = $this->json('POST', '{ invalid json')->withParsedBody(['_token' => $this->token]);
        $this->assertRefused(CsrfFailureReason::Ambiguous, $malformed);
    }

    public function testConflictingContentTypeHeadersAreAmbiguous(): void
    {
        $request = $this->json('POST', '{}')
            ->withHeader('Content-Type', ['application/json', 'application/x-www-form-urlencoded'])
            ->withParsedBody(['_token' => $this->token]);

        $this->assertRefused(CsrfFailureReason::Ambiguous, $request);
    }

    public function testInaccessibleParsedBodyPropertiesAreRejectedWithoutThrowing(): void
    {
        $parsed = new class ($this->token) {
            private string $_token;

            public function __construct(string $token)
            {
                $this->_token = $token;
            }

            public function value(): string
            {
                return $this->_token;
            }
        };

        self::assertSame($this->token, $parsed->value());
        $this->assertRefused(CsrfFailureReason::Ambiguous, $this->request('POST')->withParsedBody($parsed));
    }

    public function testTokensInTheQueryStringAreRefused(): void
    {
        $this->assertRefused(CsrfFailureReason::TokenInQuery, $this->request('POST', '/save?_token=' . $this->token)->withHeader('X-CSRF-Token', $this->token));
        $this->assertRefused(CsrfFailureReason::TokenInQuery, $this->request('POST', '/save?_token[]=x')->withHeader('X-CSRF-Token', $this->token));
        $this->assertRefused(CsrfFailureReason::TokenInQuery, $this->request('POST', '/save')->withQueryParams(['_token' => $this->token])->withHeader('X-CSRF-Token', $this->token));
    }

    public function testMethodOverrideOnASafeMethodIsRefused(): void
    {
        $this->assertRefused(CsrfFailureReason::MethodOverrideOnSafeMethod, $this->request('GET', '/items?_method=DELETE'));
        $this->assertRefused(CsrfFailureReason::MethodOverrideOnSafeMethod, $this->request('GET')->withHeader('X-HTTP-Method-Override', 'DELETE'));
        $this->assertRefused(CsrfFailureReason::MethodOverrideOnSafeMethod, $this->request('HEAD')->withHeader('X-HTTP-Method', 'PUT'));
        $this->assertRefused(CsrfFailureReason::MethodOverrideOnSafeMethod, $this->request('GET')->withParsedBody(['_method' => 'PATCH']));
        $this->assertRefused(CsrfFailureReason::MethodOverrideOnSafeMethod, $this->form('GET', '_method=DELETE'));
        // An override on POST is still a protected request: the token decides.
        $this->assertRefused(CsrfFailureReason::Missing, $this->request('POST')->withParsedBody(['_method' => 'DELETE']));
        $this->assertPasses($this->request('POST')->withParsedBody(['_method' => 'DELETE', '_token' => $this->token]));
    }

    public function testCrossSiteFetchMetadataIsRefusedEvenWithAValidToken(): void
    {
        $request = $this->request('POST')->withHeader('X-CSRF-Token', $this->token);
        $this->assertRefused(CsrfFailureReason::CrossSite, $request->withHeader('Sec-Fetch-Site', 'cross-site'));
        $this->assertRefused(CsrfFailureReason::CrossSite, $request->withHeader('Sec-Fetch-Site', 'bogus'));
        $this->assertRefused(CsrfFailureReason::CrossSite, $request->withHeader('Sec-Fetch-Site', ['same-origin', 'cross-site']));
        foreach (['same-origin', 'same-site', 'none'] as $value) {
            $this->assertPasses($request->withHeader('Sec-Fetch-Site', $value));
        }
        $relaxed = new CsrfMiddleware($this->protector, $this->psr17, new CsrfOptions(rejectCrossSiteFetch: false));
        self::assertNull($relaxed->check($request->withHeader('Sec-Fetch-Site', 'cross-site')));
    }

    public function testOptionalOriginCheck(): void
    {
        $middleware = new CsrfMiddleware($this->protector, $this->psr17, new CsrfOptions(checkOrigin: true, trustedOrigins: ['https://admin.example.test']));
        $request = $this->request('POST', 'https://app.example.test/save')->withHeader('X-CSRF-Token', $this->token);

        self::assertNull($middleware->check($request));
        self::assertNull($middleware->check($request->withHeader('Origin', 'https://app.example.test')));
        self::assertNull($middleware->check($request->withHeader('Origin', 'https://admin.example.test')));
        foreach (['https://evil.example.test', 'null', 'https://app.example.test/', 'HTTPS://APP.EXAMPLE.TEST', 'http://app.example.test', 'https://app.example.test:443'] as $origin) {
            self::assertSame(CsrfFailureReason::UntrustedOrigin, $middleware->check($request->withHeader('Origin', $origin)), $origin);
        }
        self::assertSame(CsrfFailureReason::UntrustedOrigin, $middleware->check($request->withHeader('Origin', ['https://app.example.test', 'https://app.example.test'])));
    }

    public function testTheBodyStreamIsLeftWhereItWas(): void
    {
        $request = $this->json('POST', '{"_token":"' . $this->token . '"}');
        $request->getBody()->seek(3);
        $this->assertPasses($request);
        self::assertSame(3, $request->getBody()->tell());
    }

    public function testBodiesThatCannotBeInspectedFallBackToTheParsedBody(): void
    {
        $limited = new CsrfMiddleware($this->protector, $this->psr17, new CsrfOptions(maxInspectedBodyBytes: 1024));
        $large = '_token=' . $this->protector->issueToken() . '&pad=' . str_repeat('x', 2000) . '&_token=' . $this->token;
        $request = $this->form('POST', $large)->withParsedBody(['_token' => $this->token]);
        // Too large to inspect: the parsed (last) value decides, and it must still be a valid token.
        self::assertNull($limited->check($request));

        $unseekable = $this->request('POST')
            ->withHeader('Content-Type', 'application/json')
            ->withBody(new class ('{"_token":"' . $this->token . '"}') implements StreamInterface {
                public function __construct(private string $data)
                {
                }

                public function __toString(): string
                {
                    return $this->data;
                }

                public function close(): void
                {
                }

                public function detach()
                {
                    return null;
                }

                public function getSize(): int
                {
                    return strlen($this->data);
                }

                public function tell(): int
                {
                    return 0;
                }

                public function eof(): bool
                {
                    return false;
                }

                public function isSeekable(): bool
                {
                    return false;
                }

                public function seek(int $offset, int $whence = SEEK_SET): void
                {
                    throw new \RuntimeException('Not seekable.');
                }

                public function rewind(): void
                {
                    throw new \RuntimeException('Not seekable.');
                }

                public function isWritable(): bool
                {
                    return false;
                }

                public function write(string $string): int
                {
                    throw new \RuntimeException('Not writable.');
                }

                public function isReadable(): bool
                {
                    return true;
                }

                public function read(int $length): string
                {
                    throw new \RuntimeException('Must not be read.');
                }

                public function getContents(): string
                {
                    throw new \RuntimeException('Must not be read.');
                }

                public function getMetadata(?string $key = null)
                {
                    return null;
                }
            });
        $this->assertRefused(CsrfFailureReason::Missing, $unseekable);
        $this->assertPasses($unseekable->withParsedBody(['_token' => $this->token]));
    }

    public function testJsonCanBeDisabledAndFieldNamesConfigured(): void
    {
        $noJson = new CsrfMiddleware($this->protector, $this->psr17, new CsrfOptions(acceptJson: false));
        self::assertSame(CsrfFailureReason::Missing, $noJson->check($this->json('POST', '{"_token":"' . $this->token . '"}')));

        $custom = new CsrfMiddleware($this->protector, $this->psr17, new CsrfOptions(headerName: 'X-XSRF', formField: 'csrf', jsonField: 'csrf_token'));
        self::assertNull($custom->check($this->request('POST')->withHeader('X-XSRF', $this->token)));
        self::assertNull($custom->check($this->request('POST')->withParsedBody(['csrf' => $this->token])));
        self::assertNull($custom->check($this->json('POST', '{"csrf_token":"' . $this->token . '"}')));
        self::assertSame(CsrfFailureReason::Missing, $custom->check($this->request('POST')->withParsedBody(['_token' => $this->token])));
    }

    public function testTheProtectorCanBeResolvedPerRequest(): void
    {
        $resolved = 0;
        $middleware = new CsrfMiddleware(function (ServerRequestInterface $request) use (&$resolved): CsrfProtector {
            ++$resolved;

            return $this->protector;
        }, $this->psr17);

        self::assertNull($middleware->check($this->request('GET')));
        self::assertSame(0, $resolved, 'Safe requests must not resolve the protector (no session is opened).');
        self::assertNull($middleware->check($this->request('POST')->withHeader('X-CSRF-Token', $this->token)));
        self::assertSame(1, $resolved);
    }

    /** @return iterable<string, array{callable(): CsrfOptions}> */
    public static function invalidOptions(): iterable
    {
        yield 'header with space' => [static fn (): CsrfOptions => new CsrfOptions(headerName: 'X CSRF')];
        yield 'field with dot' => [static fn (): CsrfOptions => new CsrfOptions(formField: 'a.b')];
        yield 'field equals override' => [static fn (): CsrfOptions => new CsrfOptions(formField: '_method')];
        yield 'unsafe method declared safe' => [static fn (): CsrfOptions => new CsrfOptions(safeMethods: ['GET', 'POST'])];
        yield 'lower-case method' => [static fn (): CsrfOptions => new CsrfOptions(safeMethods: ['get'])];
        yield 'origin with path' => [static fn (): CsrfOptions => new CsrfOptions(checkOrigin: true, trustedOrigins: ['https://a.test/'])];
        yield 'origin wildcard' => [static fn (): CsrfOptions => new CsrfOptions(checkOrigin: true, trustedOrigins: ['https://*.a.test'])];
        yield 'origins without check' => [static fn (): CsrfOptions => new CsrfOptions(trustedOrigins: ['https://a.test'])];
        yield 'tiny body limit' => [static fn (): CsrfOptions => new CsrfOptions(maxInspectedBodyBytes: 10)];
    }

    #[DataProvider('invalidOptions')]
    public function testInvalidOptionsAreRefused(callable $factory): void
    {
        $this->expectException(InvalidArgumentException::class);
        $factory();
    }

    private function middleware(): CsrfMiddleware
    {
        return new CsrfMiddleware($this->protector, $this->psr17);
    }

    private function request(string $method, string $uri = '/save'): ServerRequestInterface
    {
        $request = $this->psr17->createServerRequest($method, $uri);
        $query = $request->getUri()->getQuery();
        if ($query !== '') {
            parse_str($query, $params);
            $request = $request->withQueryParams($params);
        }

        return $request;
    }

    private function form(string $method, string $body): ServerRequestInterface
    {
        parse_str($body, $parsed);

        return $this->request($method)
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withBody(Stream::create($body))
            ->withParsedBody($parsed);
    }

    private function json(string $method, string $body, string $type = 'application/json; charset=utf-8'): ServerRequestInterface
    {
        return $this->request($method)->withHeader('Content-Type', $type)->withBody(Stream::create($body));
    }

    private function assertPasses(ServerRequestInterface $request): void
    {
        $handler = new RecordingHandler();
        $response = $this->middleware()->process($request, $handler);
        self::assertSame(1, $handler->calls, 'The request should have reached the handler: ' . $request->getMethod());
        self::assertSame(200, $response->getStatusCode());
    }

    private function assertRefused(CsrfFailureReason $expected, ServerRequestInterface $request, string $message = ''): void
    {
        self::assertSame($expected, $this->middleware()->check($request), $message);
        $handler = new RecordingHandler();
        self::assertSame(403, $this->middleware()->process($request, $handler)->getStatusCode());
        self::assertSame(0, $handler->calls);
    }
}
