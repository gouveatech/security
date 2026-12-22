<?php

declare(strict_types=1);

/*
 * Cross-candidate integration, run by scripts/session-integration.php inside a consumer that installed the
 * gouveatech/security and gouveatech/session candidates next to the published Core, HTTP, Authentication,
 * Authorization, Multitenant, DataLayer and Encryption releases. Synthetic users and a disposable SQLite file.
 */

require getcwd() . '/vendor/autoload.php';

use GouveaTech\Authentication\Config\AuthenticationConfiguration;
use GouveaTech\Authentication\Contract\AuthenticatableInterface;
use GouveaTech\Authentication\Contract\AuthenticationContextResolverInterface;
use GouveaTech\Authentication\Contract\AuthenticationRateLimiterInterface;
use GouveaTech\Authentication\Contract\AuthenticationServiceInterface;
use GouveaTech\Authentication\Contract\UserProviderInterface;
use GouveaTech\Authentication\Http\AuthenticationMiddleware;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Authentication\Provider\AuthenticationServiceProvider;
use GouveaTech\Authorization\Authorization\AuthorizationManager;
use GouveaTech\Authorization\Authorization\AuthorizationTenantMode;
use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Context\TenantReference;
use GouveaTech\Authorization\Contract\PermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\RoleAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\TenantMembershipProviderInterface;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Authorization\Request\AuthorizationRequest;
use GouveaTech\Authorization\Role\RoleName;
use GouveaTech\Core\Application\Application;
use GouveaTech\Core\Container\Container;
use GouveaTech\DataLayer\Connection;
use GouveaTech\DataLayer\ConnectionConfig;
use GouveaTech\Encryption\Algorithm;
use GouveaTech\Encryption\Cipher;
use GouveaTech\Encryption\EncryptionKey;
use GouveaTech\Encryption\KeyId;
use GouveaTech\Encryption\Keyring;
use GouveaTech\Http\Factory\ResponseFactory;
use GouveaTech\Http\Provider\HttpServiceProvider;
use GouveaTech\Http\Routing\Router;
use GouveaTech\Multitenant\Tenant;
use GouveaTech\Multitenant\TenantContext;
use GouveaTech\Multitenant\TenantId;
use GouveaTech\Multitenant\TenantScope;
use GouveaTech\Security\Clock\ClockInterface;
use GouveaTech\Security\Csrf\CsrfProtector;
use GouveaTech\Security\Http\Cors\CorsMiddleware;
use GouveaTech\Security\Http\Cors\CorsPolicy;
use GouveaTech\Security\Http\Csrf\CsrfMiddleware;
use GouveaTech\Security\Password\PasswordHasher;
use GouveaTech\Security\SignedUrl\SigningKey;
use GouveaTech\Security\SignedUrl\SigningKeyring;
use GouveaTech\Security\SignedUrl\UrlSigner;
use GouveaTech\Session\Config\SessionConfiguration;
use GouveaTech\Session\Contract\SessionManagerInterface;
use GouveaTech\Session\Csrf\SessionCsrfTokenStore;
use GouveaTech\Session\Http\SessionMiddleware;
use GouveaTech\Session\Integration\Multitenant\TenantSessionNamespace;
use GouveaTech\Session\Provider\SessionServiceProvider;
use GouveaTech\Session\Storage\Backend\PdoSessionBackend;
use GouveaTech\Session\Storage\Backend\PdoSessionSchema;
use GouveaTech\Session\Storage\Codec\EncryptedPayloadCodec;
use GouveaTech\Session\Storage\Distributed\DistributedSessionStore;
use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;

const COOKIE = 'GTPORTAL';
const ORIGIN = 'https://portal.example.test';

final class SmokeUser implements AuthenticatableInterface
{
    public function __construct(private readonly string $hash)
    {
    }

    public function authenticationSubject(): string
    {
        return 'user';
    }

    public function authenticationIdentifier(): string
    {
        return 'alice';
    }

    public function authenticationContext(): string
    {
        return 'default';
    }

    public function authenticationPasswordHash(): string
    {
        return $this->hash;
    }

    public function authenticationVersion(): string
    {
        return '1';
    }

    public function authenticationEnabled(): bool
    {
        return true;
    }
}

final class SmokeUsers implements UserProviderInterface
{
    public function __construct(private readonly SmokeUser $user)
    {
    }

    public function retrieveByCredentials(#[\SensitiveParameter] string $identifier, string $context): ?AuthenticatableInterface
    {
        return $identifier === 'alice@example.test' && $context === 'default' ? $this->user : null;
    }

    public function retrieveByIdentity(AuthenticatedIdentity $identity): ?AuthenticatableInterface
    {
        return $identity->matches($this->user) ? $this->user : null;
    }

    public function updatePasswordHash(AuthenticatableInterface $user, #[\SensitiveParameter] string $passwordHash, #[\SensitiveParameter] string $expectedVersion): bool
    {
        return false;
    }

    public function replacePassword(AuthenticatableInterface $user, #[\SensitiveParameter] string $passwordHash, #[\SensitiveParameter] string $expectedVersion): bool
    {
        return false;
    }
}

final class SmokeRateLimiter implements AuthenticationRateLimiterInterface
{
    public function acquire(#[\SensitiveParameter] string $bucket): bool
    {
        return true;
    }

    public function reset(#[\SensitiveParameter] string $bucket): void
    {
    }
}

final class SmokeContextResolver implements AuthenticationContextResolverInterface
{
    public function resolveContext(ServerRequestInterface $request): string
    {
        return 'default';
    }
}

final class SmokeRoles implements RoleAssignmentProviderInterface
{
    public function rolesFor(AuthorizationPrincipal $principal, AuthorizationContext $context): iterable
    {
        return $principal->identifier === 'alice' ? [new RoleName('analyst')] : [];
    }
}

final class SmokePermissions implements PermissionAssignmentProviderInterface
{
    public function directVotesFor(AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
    {
        return [];
    }

    public function roleVotesFor(RoleName $role, AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
    {
        return $role->value === 'analyst' && $permission->value === 'reports.read' ? [AuthorizationVote::GRANT] : [];
    }
}

final class SmokeMembership implements TenantMembershipProviderInterface
{
    public function belongsTo(AuthorizationPrincipal $principal, TenantReference $tenant): bool
    {
        return $principal->identifier === 'alice' && $tenant->equals(TenantReference::fromMultitenantId(TenantId::fromText('acme')));
    }
}

function check(bool $condition, string $label): void
{
    if (!$condition) {
        // An exception, not exit(): the finally block below must still delete the database.
        throw new RuntimeException('FAILED: ' . $label);
    }
    echo "ok  {$label}\n";
}

$path = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'gt-security-session-' . bin2hex(random_bytes(6)) . '.sqlite';

// Everything that holds the connection lives inside this function, so the file can be deleted afterwards
// (Windows refuses to delete a file that is still open).
$run = static function (string $path): void {
    $connection = Connection::connect(ConnectionConfig::sqlite($path));
    foreach (PdoSessionSchema::statements('sqlite') as $statement) {
        $connection->executeStatement($statement);
    }
    $failures = [];

    $tenants = new TenantScope();
    $psr17 = new Psr17Factory();
    $configuration = new SessionConfiguration(name: COOKIE);
    $algorithm = Algorithm::XChaCha20Poly1305->isAvailable() ? Algorithm::XChaCha20Poly1305 : Algorithm::Aes256Gcm;
    $codec = new EncryptedPayloadCodec(new Cipher(new Keyring(EncryptionKey::generate(KeyId::fromString('smoke-1'))), $algorithm));
    $resolver = TenantSessionNamespace::resolver($tenants, 'portal');
    $clock = new class implements ClockInterface {
        public int $time = 1_800_000_000;

        public function now(): int
        {
            return $this->time;
        }
    };
    $signer = new UrlSigner(new SigningKeyring(new SigningKey('smoke-1', random_bytes(32))), $clock);
    $authorization = new AuthorizationManager(new SmokeRoles(), new SmokePermissions(), AuthorizationTenantMode::STRICT_MULTITENANT, new SmokeMembership());
    $sessionOf = static function (ServerRequestInterface $request): SessionManagerInterface {
        $session = $request->getAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE);
        if (!$session instanceof SessionManagerInterface) {
            throw new RuntimeException('The request session is unavailable.');
        }

        return $session;
    };
    $protectorOf = static fn (ServerRequestInterface $request): CsrfProtector => new CsrfProtector(new SessionCsrfTokenStore($sessionOf($request)));

    $application = new Application();
    $container = $application->container();
    $container->instance(UserProviderInterface::class, new SmokeUsers(new SmokeUser((new PasswordHasher())->hash('synthetic-password-1'))));
    $container->instance(AuthenticationRateLimiterInterface::class, new SmokeRateLimiter());
    $http = new HttpServiceProvider(
        configureRoutes: static function (Router $router, Container $container) use ($configuration, $authorization, $tenants, $sessionOf, $protectorOf, $signer): void {
            $responses = $container->get(ResponseFactory::class);
            $responseFactory = $container->get(ResponseFactoryInterface::class);
            $streamFactory = $container->get(StreamFactoryInterface::class);
            if (!$responses instanceof ResponseFactory || !$responseFactory instanceof ResponseFactoryInterface || !$streamFactory instanceof StreamFactoryInterface) {
                throw new RuntimeException('PSR-17 factories are unavailable.');
            }
            $authentication = new AuthenticationMiddleware($container, $responseFactory, $streamFactory, $configuration, new SmokeContextResolver());
            $service = static function () use ($container): AuthenticationServiceInterface {
                $service = $container->get(AuthenticationServiceInterface::class);
                if (!$service instanceof AuthenticationServiceInterface) {
                    throw new RuntimeException('Authentication is unavailable.');
                }

                return $service;
            };

            $router->get('/csrf', static fn (ServerRequestInterface $request) => $responses->text($protectorOf($request)->issueToken()));
            $router->post('/login', static function (ServerRequestInterface $request) use ($responses, $sessionOf, $service) {
                $identity = $service()->authenticate('alice@example.test', 'synthetic-password-1', $sessionOf($request));

                return $responses->text($identity === null ? 'Login rejected.' : 'Login accepted.');
            });
            $router->get('/reports', static function (ServerRequestInterface $request) use ($responses, $authorization, $tenants) {
                $identity = $request->getAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE);
                if (!$identity instanceof AuthenticatedIdentity) {
                    return $responses->text('Unauthenticated.', 401);
                }
                $decision = $authorization->decide(new AuthorizationRequest(
                    AuthorizationPrincipal::fromAuthenticatedIdentity($identity),
                    new PermissionName('reports.read'),
                    new AuthorizationContext(TenantReference::fromMultitenantId($tenants->requireCurrent()->tenantId())),
                ));

                return $decision->isGranted() ? $responses->text('reports for ' . $identity->identifier) : $responses->text('Forbidden.', 403);
            })->middleware($authentication);
            $router->get('/exports/{id}', static function (ServerRequestInterface $request) use ($responses, $tenants, $signer) {
                $tenant = $tenants->requireCurrent()->tenantId()->canonicalValue();
                $status = $signer->verifyRequest($request, 'export.download', $tenant);

                return $status->isValid() ? $responses->text('export') : $responses->text('Link not valid.', 403);
            });
            $router->post('/logout', static function (ServerRequestInterface $request) use ($responses, $sessionOf, $service) {
                $service()->logout($sessionOf($request));

                return $responses->text('Logged out.');
            })->middleware($authentication);
        },
        middleware: [
            new CorsMiddleware(new CorsPolicy([ORIGIN], ['GET', 'POST'], ['Content-Type', 'X-CSRF-Token'], allowCredentials: true), $psr17),
            new SessionMiddleware($container),
            new CsrfMiddleware($protectorOf, $psr17),
        ],
        reporter: static function (Throwable $failure) use (&$failures): void {
            $failures[] = $failure::class . ': ' . $failure->getMessage();
        },
    );
    $application->registerProvider(new SessionServiceProvider(
        $configuration,
        static fn (): DistributedSessionStore => new DistributedSessionStore(PdoSessionBackend::fromDataLayer($connection), $resolver, codec: $codec),
    ));
    $application->registerProvider(new AuthenticationServiceProvider(new AuthenticationConfiguration(str_repeat('synthetic-key-', 3))));
    $application->registerProvider($http);
    $application->boot();
    $kernel = $http->kernel();

    /** @param array<string, string> $headers */
    $send = static function (string $tenant, string $method, string $target, ?string $cookie, array $headers = []) use ($psr17, $tenants, $kernel): ResponseInterface {
        $request = $psr17->createServerRequest($method, str_starts_with($target, 'http') ? $target : 'https://portal.example.test' . $target);
        if ($cookie !== null) {
            $request = $request->withCookieParams([COOKIE => $cookie]);
        }
        foreach ($headers as $name => $value) {
            $request = $request->withHeader($name, $value);
        }

        return $tenants->run(new TenantContext(new Tenant(TenantId::fromText($tenant))), static fn (): ResponseInterface => $kernel->handle($request));
    };
    $cookieOf = static function (ResponseInterface $response): ?string {
        foreach ($response->getHeader('Set-Cookie') as $header) {
            if (preg_match('/\A' . COOKIE . '=([0-9a-f]{64});/', $header, $match) === 1) {
                return $match[1];
            }
        }

        return null;
    };

    $first = $send('acme', 'GET', '/csrf', null, ['Origin' => ORIGIN]);
    $anonymous = $cookieOf($first);
    $token = (string) $first->getBody();
    check($first->getStatusCode() === 200 && $anonymous !== null, 'CSRF token issued into a distributed, encrypted, tenant-scoped session');
    check($first->getHeaderLine('Access-Control-Allow-Origin') === ORIGIN, 'CORS grants the portal origin');

    check($send('acme', 'POST', '/login', $anonymous)->getStatusCode() === 403, 'login without a CSRF token is refused by the middleware');
    check($send('acme', 'POST', '/login', $anonymous, ['X-CSRF-Token' => $token, 'Sec-Fetch-Site' => 'cross-site'])->getStatusCode() === 403, 'cross-site login with a valid token is refused');
    check($send('globex', 'POST', '/login', $anonymous, ['X-CSRF-Token' => $token])->getStatusCode() === 403, 'the token does not exist in another tenant\'s session');

    $login = $send('acme', 'POST', '/login', $anonymous, ['X-CSRF-Token' => $token]);
    $authenticated = $cookieOf($login);
    check((string) $login->getBody() === 'Login accepted.', 'login with the session CSRF token succeeds');
    check($authenticated !== null && $authenticated !== $anonymous, 'login rotates the session identifier');
    check($send('acme', 'GET', '/reports', $authenticated)->getStatusCode() === 200, 'the authenticated session is authorized in its tenant');
    check($send('acme', 'GET', '/reports', $anonymous)->getStatusCode() !== 200, 'the pre-login identifier is dead');
    check($send('globex', 'GET', '/reports', $authenticated)->getStatusCode() !== 200, 'the session does not reach another tenant');

    $url = $signer->sign('/exports/9', 'export.download', 300, 'GET', TenantId::fromText('acme')->canonicalValue());
    check($send('acme', 'GET', $url, null)->getStatusCode() === 200, 'signed export link works for its tenant');
    check($send('globex', 'GET', $url, null)->getStatusCode() === 403, 'signed export link is refused for another tenant');
    $clock->time += 301;
    check($send('acme', 'GET', $url, null)->getStatusCode() === 403, 'signed export link is refused after its TTL');

    $preflight = $send('acme', 'OPTIONS', '/login', null, ['Origin' => 'https://evil.example.test', 'Access-Control-Request-Method' => 'POST']);
    check($preflight->getStatusCode() === 403, 'CORS preflight from another origin is refused');

    $logout = $send('acme', 'POST', '/logout', $authenticated, ['X-CSRF-Token' => $token]);
    check((string) $logout->getBody() === 'Logged out.', 'the token survived the rotation and authorizes logout');
    check(str_contains($logout->getHeaderLine('Set-Cookie'), 'Max-Age=0'), 'logout expires the cookie');
    check($send('acme', 'GET', '/reports', $authenticated)->getStatusCode() !== 200, 'the session is gone after logout');
    check($send('acme', 'POST', '/login', $authenticated, ['X-CSRF-Token' => $token])->getStatusCode() === 403, 'the token died with the session');

    $payloads = $connection->select('SELECT payload FROM gt_sessions');
    $encrypted = $payloads !== [];
    foreach ($payloads as $row) {
        $decoded = (string) base64_decode((string) ($row['payload'] ?? ''), true);
        $encrypted = $encrypted && str_starts_with($decoded, 'gte1:') && !str_contains($decoded, 'alice');
    }
    check($encrypted, 'session payloads are encrypted at rest');
    check($failures === [], 'no unexpected server error' . ($failures === [] ? '' : ': ' . implode(' | ', $failures)));
    $application->shutdown();
};

$exit = 0;
try {
    $run($path);
} catch (Throwable $failure) {
    fwrite(STDERR, $failure->getMessage() . "\n");
    $exit = 1;
} finally {
    gc_collect_cycles();
    if (is_file($path) && !unlink($path)) {
        fwrite(STDERR, "The temporary database could not be deleted: {$path}\n");
        $exit = 1;
    }
}
if ($exit !== 0) {
    exit($exit);
}
echo "session integration ok\n";
