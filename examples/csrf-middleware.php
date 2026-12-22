<?php

declare(strict_types=1);

/*
 * PSR-15 CSRF and CORS middleware with synthetic requests (needs a PSR-7/PSR-17 implementation such as
 * nyholm/psr7 and psr/http-server-middleware). In an application, back the CsrfProtector with the request
 * session (gouveatech/session SessionCsrfTokenStore); an in-memory store keeps this example self-contained.
 * Run: php examples/csrf-middleware.php
 */

$autoload = null;
foreach ([dirname(__DIR__) . '/vendor/autoload.php', dirname(__DIR__, 3) . '/autoload.php'] as $candidate) {
    if (is_file($candidate)) {
        $autoload = $candidate;
        break;
    }
}
if ($autoload === null) {
    fwrite(STDERR, "Run composer install first.\n");
    exit(1);
}
require $autoload;

use GouveaTech\Security\Csrf\CsrfProtector;
use GouveaTech\Security\Csrf\CsrfTokenStoreInterface;
use GouveaTech\Security\Http\Cors\CorsMiddleware;
use GouveaTech\Security\Http\Cors\CorsPolicy;
use GouveaTech\Security\Http\Csrf\CsrfMiddleware;
use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

if (!class_exists(Psr17Factory::class) || !interface_exists(RequestHandlerInterface::class)) {
    fwrite(STDERR, "This example needs nyholm/psr7 and psr/http-server-middleware.\n");
    exit(64);
}

$store = new class () implements CsrfTokenStoreInterface {
    /** @var array<string, int> */
    private array $tokens = [];

    public function all(): array
    {
        return $this->tokens;
    }

    public function add(string $token, int $expiresAt, int $now, int $maximum): void
    {
        $this->tokens = array_filter($this->tokens, static fn (int $expiry): bool => $expiry > $now);
        asort($this->tokens);
        while (count($this->tokens) >= $maximum) {
            array_shift($this->tokens);
        }
        $this->tokens[$token] = $expiresAt;
    }

    public function clear(): void
    {
        $this->tokens = [];
    }
};
$psr17 = new Psr17Factory();
$protector = new CsrfProtector($store);
$app = new class ($psr17) implements RequestHandlerInterface {
    public function __construct(private readonly Psr17Factory $psr17)
    {
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        return $this->psr17->createResponse(200);
    }
};
$cors = new CorsMiddleware(new CorsPolicy(['https://app.example.test'], ['GET', 'POST'], ['Content-Type', 'X-CSRF-Token'], allowCredentials: true, maxAge: 600), $psr17);
$csrf = new CsrfMiddleware($protector, $psr17);
$pipeline = static fn (ServerRequestInterface $request): ResponseInterface => $cors->process($request, new class ($csrf, $app) implements RequestHandlerInterface {
    public function __construct(private readonly CsrfMiddleware $csrf, private readonly RequestHandlerInterface $app)
    {
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        return $this->csrf->process($request, $this->app);
    }
});

$token = $protector->issueToken();
$post = $psr17->createServerRequest('POST', 'https://api.example.test/orders')->withHeader('Origin', 'https://app.example.test');
$preflight = $psr17->createServerRequest('OPTIONS', 'https://api.example.test/orders')
    ->withHeader('Origin', 'https://app.example.test')
    ->withHeader('Access-Control-Request-Method', 'POST')
    ->withHeader('Access-Control-Request-Headers', 'X-CSRF-Token');
$answer = $pipeline($preflight);
echo 'preflight from the app: ', $answer->getStatusCode(), ' ', $answer->getHeaderLine('Access-Control-Allow-Origin'), PHP_EOL;
echo 'preflight from another site: ', $pipeline($preflight->withHeader('Origin', 'https://evil.example.test'))->getStatusCode(), PHP_EOL;
echo 'POST with the token: ', $pipeline($post->withHeader('X-CSRF-Token', $token))->getStatusCode(), PHP_EOL;
echo 'POST without a token: ', $pipeline($post)->getStatusCode(), PHP_EOL;
echo 'POST with two different tokens: ', $pipeline($post->withHeader('X-CSRF-Token', $token)->withParsedBody(['_token' => $protector->issueToken()]))->getStatusCode(), PHP_EOL;
echo 'cross-site POST with the token: ', $pipeline($post->withHeader('X-CSRF-Token', $token)->withHeader('Sec-Fetch-Site', 'cross-site'))->getStatusCode(), PHP_EOL;
echo 'GET carrying _method=DELETE: ', $pipeline($psr17->createServerRequest('GET', 'https://api.example.test/orders/1?_method=DELETE')->withQueryParams(['_method' => 'DELETE']))->getStatusCode(), PHP_EOL;
