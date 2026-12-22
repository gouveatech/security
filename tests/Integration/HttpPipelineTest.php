<?php

declare(strict_types=1);

namespace GouveaTech\Security\Tests\Integration;

use GouveaTech\Core\Application\Application;
use GouveaTech\Core\Container\Container;
use GouveaTech\Http\Factory\ResponseFactory;
use GouveaTech\Http\Provider\HttpServiceProvider;
use GouveaTech\Http\Routing\Router;
use GouveaTech\Security\Csrf\CsrfProtector;
use GouveaTech\Security\Http\Cors\CorsMiddleware;
use GouveaTech\Security\Http\Cors\CorsPolicy;
use GouveaTech\Security\Http\Csrf\CsrfMiddleware;
use GouveaTech\Security\SignedUrl\SigningKey;
use GouveaTech\Security\SignedUrl\SigningKeyring;
use GouveaTech\Security\SignedUrl\UrlSigner;
use GouveaTech\Security\Tests\Support\FixedClock;
use GouveaTech\Security\Tests\Support\InMemoryCsrfTokenStore;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use RuntimeException;

/** CORS, CSRF and signed URLs in the published GouveaTech Core and HTTP pipeline, with synthetic data only. */
final class HttpPipelineTest extends TestCase
{
    private const APP = 'https://app.example.test';

    private Psr17Factory $psr17;
    private FixedClock $clock;
    private CsrfProtector $protector;
    private UrlSigner $signer;
    private RequestHandlerInterface $kernel;
    private Application $application;
    /** @var list<string> */
    private array $writes = [];

    protected function setUp(): void
    {
        $this->psr17 = new Psr17Factory();
        $this->clock = new FixedClock();
        $this->protector = new CsrfProtector(new InMemoryCsrfTokenStore(), clock: $this->clock);
        $this->signer = new UrlSigner(new SigningKeyring(new SigningKey('pipeline-1', str_repeat('k', 32))), $this->clock);
        $this->kernel = $this->boot();
    }

    protected function tearDown(): void
    {
        $this->application->shutdown();
    }

    public function testBrowserFlowFromAnAllowedOrigin(): void
    {
        $preflight = $this->send($this->request('OPTIONS', '/items')
            ->withHeader('Access-Control-Request-Method', 'POST')
            ->withHeader('Access-Control-Request-Headers', 'content-type, x-csrf-token'));
        self::assertSame(204, $preflight->getStatusCode());
        self::assertSame(self::APP, $preflight->getHeaderLine('Access-Control-Allow-Origin'));

        $token = (string) $this->send($this->request('GET', '/csrf'))->getBody();
        $created = $this->send($this->request('POST', '/items')->withHeader('X-CSRF-Token', $token)->withHeader('Sec-Fetch-Site', 'same-site'));
        self::assertSame(201, $created->getStatusCode());
        self::assertSame(self::APP, $created->getHeaderLine('Access-Control-Allow-Origin'));
        self::assertSame('true', $created->getHeaderLine('Access-Control-Allow-Credentials'));
        self::assertSame(['item'], $this->writes);
    }

    public function testForgedAndCrossSiteWritesNeverReachTheRoute(): void
    {
        $token = (string) $this->send($this->request('GET', '/csrf'))->getBody();
        $attempts = [
            $this->request('POST', '/items'),
            $this->request('POST', '/items')->withHeader('X-CSRF-Token', str_repeat('A', 43)),
            $this->request('POST', '/items')->withHeader('X-CSRF-Token', $token)->withHeader('Sec-Fetch-Site', 'cross-site'),
            $this->request('POST', '/items?_token=' . $token)->withHeader('X-CSRF-Token', $token),
            $this->request('GET', '/items?_method=DELETE'),
        ];
        foreach ($attempts as $attempt) {
            $response = $this->send($attempt);
            self::assertSame(403, $response->getStatusCode());
            self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        }
        self::assertSame([], $this->writes);
    }

    public function testOtherOriginsAreNotGrantedReadAccess(): void
    {
        $response = $this->send($this->request('GET', '/csrf')->withHeader('Origin', 'https://evil.example.test'));

        self::assertFalse($response->hasHeader('Access-Control-Allow-Origin'));
        self::assertStringContainsString('Origin', $response->getHeaderLine('Vary'));
        $preflight = $this->send($this->request('OPTIONS', '/items')
            ->withHeader('Origin', 'https://evil.example.test')
            ->withHeader('Access-Control-Request-Method', 'POST'));
        self::assertSame(403, $preflight->getStatusCode());
    }

    public function testSignedDownloadLinkIsBoundToTenantPurposeAndExpiry(): void
    {
        $url = $this->signer->sign('https://app.example.test/reports/7', 'report.download', 120, 'GET', 'tenant-acme', true);

        self::assertSame('report 7', (string) $this->send($this->psr17->createServerRequest('GET', $url))->getBody());
        self::assertSame(403, $this->send($this->psr17->createServerRequest('GET', str_replace('/reports/7', '/reports/8', $url)))->getStatusCode());
        self::assertSame(403, $this->send($this->psr17->createServerRequest('GET', $url)->withHeader('X-Tenant', 'tenant-globex'))->getStatusCode());
        $this->clock->advance(121);
        self::assertSame(410, $this->send($this->psr17->createServerRequest('GET', $url))->getStatusCode());
    }

    private function boot(): RequestHandlerInterface
    {
        $protector = $this->protector;
        $signer = $this->signer;
        $writes = &$this->writes;
        $this->application = new Application();
        $http = new HttpServiceProvider(
            configureRoutes: static function (Router $router, Container $container) use ($protector, $signer, &$writes): void {
                $responses = $container->get(ResponseFactory::class);
                if (!$responses instanceof ResponseFactory) {
                    throw new RuntimeException('The response factory is unavailable.');
                }
                $router->get('/csrf', static fn () => $responses->text($protector->issueToken()));
                $router->get('/items', static fn () => $responses->text('items'));
                $router->post('/items', static function () use ($responses, &$writes): ResponseInterface {
                    $writes[] = 'item';

                    return $responses->text('created', 201);
                });
                $router->get('/reports/{id}', static function (ServerRequestInterface $request) use ($responses, $signer): ResponseInterface {
                    $tenant = $request->getHeaderLine('X-Tenant') ?: 'tenant-acme';
                    $status = $signer->verifyRequest($request, 'report.download', $tenant);
                    if (!$status->isValid()) {
                        return $responses->text('Link not valid.', $status->value === 'expired' ? 410 : 403);
                    }
                    return $responses->text('report ' . basename($request->getUri()->getPath()));
                });
            },
            middleware: [
                new CorsMiddleware(new CorsPolicy([self::APP], ['GET', 'POST'], ['Content-Type', 'X-CSRF-Token'], allowCredentials: true, maxAge: 300), $this->psr17),
                new CsrfMiddleware($protector, $this->psr17),
            ],
        );
        $this->application->registerProvider($http);
        $this->application->boot();

        return $http->kernel();
    }

    private function request(string $method, string $path): ServerRequestInterface
    {
        $request = $this->psr17->createServerRequest($method, self::APP . $path)->withHeader('Origin', self::APP);
        parse_str($request->getUri()->getQuery(), $query);

        return $request->withQueryParams($query);
    }

    private function send(ServerRequestInterface $request): ResponseInterface
    {
        return $this->kernel->handle($request);
    }
}
