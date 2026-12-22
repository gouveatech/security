<?php

declare(strict_types=1);

/**
 * Install the published Session and Security releases and the stable framework packages from Packagist only,
 * then exercise the cross-package session/authentication/security smoke and the distributed Form Builder example.
 */

require __DIR__ . '/support.php';

$sessionReference = (string) getenv('GT_SESSION_RELEASE_REF');
$securityReference = (string) getenv('GT_SECURITY_RELEASE_REF');
if (preg_match('/\A[0-9a-f]{40}\z/D', $sessionReference) !== 1 || preg_match('/\A[0-9a-f]{40}\z/D', $securityReference) !== 1) {
    failCheck('The public integration needs the full Session and Security release commit references.');
}

$required = [
    'gouveatech/session' => '0.1.1',
    'gouveatech/security' => '0.1.1',
    'gouveatech/authentication' => '0.1.1',
    'gouveatech/form-builder' => '0.1.0',
    'gouveatech/core' => '0.1.0',
    'gouveatech/http' => '0.1.0',
    'gouveatech/mvc' => '0.1.0',
    'gouveatech/authorization' => '0.1.0',
    'gouveatech/multitenant' => '0.1.0',
    'gouveatech/datalayer' => '0.2.0',
    'gouveatech/persistence' => '0.2.0',
    'gouveatech/cache' => '0.1.0',
    'gouveatech/encryption' => '0.1.0',
    'nyholm/psr7' => '^1.8.2',
];

$work = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'gt-public-release-integration-' . bin2hex(random_bytes(6));
$app = $work . DIRECTORY_SEPARATOR . 'integrated';
$minimal = $work . DIRECTORY_SEPARATOR . 'minimal-security';
if (!mkdir($app, 0700, true) || !mkdir($minimal, 0700, true)) {
    failCheck('Could not create isolated public consumer directories.');
}
register_shutdown_function(static function () use ($work): void {
    if (is_dir($work)) {
        removeTree($work);
    }
});

$baseEnvironment = getenv();
$environment = $baseEnvironment;
$environment['COMPOSER'] = 'composer.json';
$environment['COMPOSER_HOME'] = $work . DIRECTORY_SEPARATOR . 'composer-home';
$environment['COMPOSER_CACHE_DIR'] = $work . DIRECTORY_SEPARATOR . 'composer-cache';
$environment['COMPOSER_AUTH'] = '{}';
$environment['COMPOSER_DISABLE_XDEBUG_WARN'] = '1';
$composer = composerBinary();

$consumerManifest = [
    'name' => 'gouveatech/gt-framework-029-public-integration',
    'description' => 'Temporary Packagist-only release integration consumer',
    'type' => 'project',
    'license' => 'MIT',
    'require' => $required,
    'minimum-stability' => 'stable',
    'prefer-stable' => true,
    'config' => ['allow-plugins' => false],
];
$manifestPath = $app . DIRECTORY_SEPARATOR . 'composer.json';
if (file_put_contents($manifestPath, json_encode($consumerManifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)) === false) {
    failCheck('Could not write the isolated consumer manifest.');
}

// Retry only to allow Packagist indexing to catch up after the public GitHub Release.
$installOutput = '';
$installed = false;
for ($attempt = 1; $attempt <= 24; $attempt++) {
    [$code, $installOutput] = runCommand([$composer, 'install', '--no-interaction', '--no-progress', '--prefer-dist'], $app, $environment);
    if ($code === 0) {
        $installed = true;
        break;
    }
    if ($attempt < 24) {
        echo "Packagist public install attempt {$attempt} did not resolve yet; retrying.\n";
        sleep(10);
    }
}
if (!$installed) {
    failCheck('The integrated stable consumer could not install from Packagist.', $installOutput);
}

[$code, $output] = runCommand([$composer, 'validate', '--strict'], $app, $environment);
if ($code !== 0) {
    failCheck('The integrated consumer failed Composer strict validation.', $output);
}
[$code, $output] = runCommand([$composer, 'audit', '--locked'], $app, $environment);
if ($code !== 0) {
    failCheck('The integrated consumer Composer audit failed.', $output);
}

$lockContent = file_get_contents($app . DIRECTORY_SEPARATOR . 'composer.lock');
if (!is_string($lockContent)) {
    failCheck('The integrated consumer lock file is missing.');
}
$lock = json_decode($lockContent, true, 512, JSON_THROW_ON_ERROR);
if (!is_array($lock)) {
    failCheck('The integrated consumer manifest or lock file is invalid.');
}
$lockedPackages = [];
foreach (['packages', 'packages-dev'] as $section) {
    $sectionPackages = $lock[$section] ?? [];
    if (!is_array($sectionPackages)) {
        failCheck('The integrated consumer lock file has an invalid package list.');
    }
    foreach ($sectionPackages as $package) {
        if (!is_array($package) || !is_string($package['name'] ?? null) || !is_string($package['version'] ?? null)) {
            failCheck('The integrated consumer lock contains an invalid package entry.');
        }
        $name = $package['name'];
        $version = $package['version'];
        $lockedPackages[$name] = $package;
        if (array_key_exists('alias', $package)
            || (str_starts_with($name, 'gouveatech/') && preg_match('/(?:^|[.-])(?:dev|alpha|beta|rc)(?:[.-]|$)/i', $version) === 1)
        ) {
            failCheck('The public consumer resolved a development or aliased package: ' . $name . ' ' . $version);
        }
    }
}

foreach ($required as $name => $version) {
    if (!str_starts_with($name, 'gouveatech/')) {
        continue;
    }
    $package = $lockedPackages[$name] ?? null;
    if (!is_array($package) || ltrim($package['version'], 'v') !== $version) {
        failCheck('The public consumer did not resolve the requested stable version: ' . $name);
    }
    $source = $package['source'] ?? null;
    $dist = $package['dist'] ?? null;
    if (!is_array($source)
        || !is_array($dist)
        || !is_string($source['reference'] ?? null)
        || !is_string($dist['reference'] ?? null)
        || $source['reference'] !== $dist['reference']
        || ($dist['type'] ?? null) !== 'zip'
    ) {
        failCheck('The public source/dist references are missing or inconsistent for ' . $name);
    }
    if (($name === 'gouveatech/session' && $source['reference'] !== $sessionReference)
        || ($name === 'gouveatech/security' && $source['reference'] !== $securityReference)
    ) {
        failCheck('The Packagist reference does not match the verified release tag for ' . $name);
    }
    $packageDirectory = $app . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $name);
    if (!is_file($packageDirectory . DIRECTORY_SEPARATOR . 'composer.json')) {
        failCheck('The package was not installed under vendor: ' . $name);
    }
    echo 'installed ', $name, ' ', $package['version'], ' source/dist ', $source['reference'], "\n";
}

assertDistributedFiles($app . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'gouveatech' . DIRECTORY_SEPARATOR . 'security');
$sessionDirectory = $app . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'gouveatech' . DIRECTORY_SEPARATOR . 'session';
foreach (['src/SessionManager.php', 'examples/http/demo.php', 'README.md', 'CHANGELOG.md', 'LICENSE', 'SECURITY.md'] as $expected) {
    if (!is_file($sessionDirectory . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $expected))) {
        failCheck('The public Session dist is missing ' . $expected);
    }
}
foreach (['tests', '.github', 'docs/mission', 'scripts', 'phpunit.xml.dist', 'phpstan.neon', 'composer.lock'] as $excluded) {
    if (file_exists($sessionDirectory . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $excluded))) {
        failCheck('The public Session dist contains excluded development path ' . $excluded);
    }
}

$autoloadCheck = <<<'PHP'
<?php
declare(strict_types=1);
require __DIR__ . '/vendor/autoload.php';
$classes = [
    'GouveaTech\\Session\\SessionManager',
    'GouveaTech\\Security\\Password\\PasswordHasher',
    'GouveaTech\\Authentication\\Http\\AuthenticationMiddleware',
    'GouveaTech\\Authorization\\Authorization\\AuthorizationManager',
    'GouveaTech\\Core\\Application\\Application',
    'GouveaTech\\Http\\Routing\\Router',
    'GouveaTech\\Mvc\\Provider\\MvcServiceProvider',
    'GouveaTech\\Multitenant\\TenantContext',
    'GouveaTech\\DataLayer\\Connection',
    'GouveaTech\\Persistence\\Migration\\MigrationRunner',
    'GouveaTech\\Cache\\CachePool',
    'GouveaTech\\Encryption\\Cipher',
];
foreach ($classes as $class) {
    if (!class_exists($class)) {
        fwrite(STDERR, 'Autoload failed for ' . $class . PHP_EOL);
        exit(1);
    }
}
echo "public package classes autoloaded\n";
PHP;
$autoloadCheckPath = $app . DIRECTORY_SEPARATOR . 'public-package-autoload-check.php';
if (file_put_contents($autoloadCheckPath, $autoloadCheck) === false) {
    failCheck('Could not write the public autoload smoke.');
}
$smokePath = $app . DIRECTORY_SEPARATOR . 'session-integration-smoke.php';
if (!copy(__DIR__ . DIRECTORY_SEPARATOR . 'fixtures' . DIRECTORY_SEPARATOR . 'session-integration-smoke.php', $smokePath)) {
    failCheck('Could not copy the isolated integration smoke into the consumer.');
}
$formBuilderExample = $app . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'gouveatech' . DIRECTORY_SEPARATOR . 'form-builder' . DIRECTORY_SEPARATOR . 'examples' . DIRECTORY_SEPARATOR . 'quickstart.php';
if (!is_file($formBuilderExample)) {
    failCheck('The public Form Builder quickstart is missing from the consumer.');
}

foreach (['default' => [], 'classmap-authoritative' => ['--classmap-authoritative']] as $mode => $flags) {
    [$code, $output] = runCommand([$composer, 'dump-autoload', '--no-interaction', ...$flags], $app, $environment);
    if ($code !== 0) {
        failCheck('Composer dump-autoload failed in ' . $mode . ' mode.', $output);
    }
    foreach ([$autoloadCheckPath, $smokePath, $formBuilderExample] as $script) {
        [$code, $output] = runCommand([PHP_BINARY, '-d', 'display_errors=stderr', '-d', 'error_reporting=-1', $script], $app, $environment);
        foreach (['Warning:', 'Deprecated:', 'Notice:', 'Fatal error'] as $forbidden) {
            if (str_contains($output, $forbidden)) {
                failCheck($mode . ' public runtime emitted ' . $forbidden, $output);
            }
        }
        if ($code !== 0) {
            failCheck($mode . ' public runtime smoke failed.', $output);
        }
        if ($script === $smokePath && !str_contains($output, 'session integration ok')) {
            failCheck('The public Session/Security integration marker is missing.', $output);
        }
        if ($script === $formBuilderExample && (!str_contains($output, 'rendered:') || !str_contains($output, 'valid submission: Valid'))) {
            failCheck('The public Form Builder quickstart did not pass.', $output);
        }
        if ($script === $autoloadCheckPath && !str_contains($output, 'public package classes autoloaded')) {
            failCheck('The public GouveaTech package autoload smoke did not pass.', $output);
        }
    }
    echo 'ok public integrated smoke with ', $mode, " autoload\n";
}

// The standalone Security consumer must install without optional PSR middleware packages.
$minimalManifest = [
    'name' => 'gouveatech/gt-framework-029-security-minimal-consumer',
    'description' => 'Temporary minimal Security Packagist consumer',
    'type' => 'project',
    'license' => 'MIT',
    'require' => ['gouveatech/security' => '0.1.1'],
    'minimum-stability' => 'stable',
    'prefer-stable' => true,
    'config' => ['allow-plugins' => false],
];
if (file_put_contents($minimal . DIRECTORY_SEPARATOR . 'composer.json', json_encode($minimalManifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)) === false) {
    failCheck('Could not write the isolated minimal Security manifest.');
}
$minimalEnvironment = $environment;
$minimalEnvironment['COMPOSER_HOME'] = $work . DIRECTORY_SEPARATOR . 'minimal-composer-home';
$minimalEnvironment['COMPOSER_CACHE_DIR'] = $work . DIRECTORY_SEPARATOR . 'minimal-composer-cache';
[$code, $output] = runCommand([$composer, 'install', '--no-interaction', '--no-progress', '--prefer-dist'], $minimal, $minimalEnvironment);
if ($code !== 0) {
    failCheck('The minimal Security consumer install failed.', $output);
}
foreach ([[$composer, 'validate', '--strict'], [$composer, 'audit', '--locked']] as $command) {
    [$code, $output] = runCommand($command, $minimal, $minimalEnvironment);
    if ($code !== 0) {
        failCheck('The minimal Security consumer Composer check failed.', $output);
    }
}
$minimalLockContent = file_get_contents($minimal . DIRECTORY_SEPARATOR . 'composer.lock');
if (!is_string($minimalLockContent)) {
    failCheck('The minimal Security consumer lock file is missing.');
}
$minimalLock = json_decode($minimalLockContent, true, 512, JSON_THROW_ON_ERROR);
if (!is_array($minimalLock)) {
    failCheck('The minimal Security consumer lock file is invalid.');
}
$minimalPackages = $minimalLock['packages'] ?? [];
if (!is_array($minimalPackages)) {
    failCheck('The minimal Security consumer lock has an invalid package list.');
}
foreach ($minimalPackages as $package) {
    if (is_array($package) && in_array($package['name'] ?? null, ['psr/http-message', 'psr/http-server-middleware', 'psr/http-factory', 'nyholm/psr7'], true)) {
        failCheck('The minimal Security consumer unexpectedly resolved optional PSR dependencies.');
    }
}
$minimalAutoload = <<<'PHP'
<?php
declare(strict_types=1);
require __DIR__ . '/vendor/autoload.php';
if (!class_exists('GouveaTech\\Security\\Password\\PasswordHasher')) {
    fwrite(STDERR, "Minimal Security autoload failed\n");
    exit(1);
}
echo "minimal Security autoload passed\n";
PHP;
if (file_put_contents($minimal . DIRECTORY_SEPARATOR . 'autoload-check.php', $minimalAutoload) === false) {
    failCheck('Could not write the minimal Security autoload smoke.');
}
[$code, $output] = runCommand([PHP_BINARY, $minimal . DIRECTORY_SEPARATOR . 'autoload-check.php'], $minimal, $minimalEnvironment);
if ($code !== 0 || !str_contains($output, 'minimal Security autoload passed')) {
    failCheck('The minimal Security runtime smoke failed.', $output);
}

removeTree($work);
if (is_dir($work)) {
    failCheck('The isolated public consumer could not be removed.');
}
echo "public Packagist integration and minimal consumer passed\n";
