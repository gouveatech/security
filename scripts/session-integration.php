<?php

declare(strict_types=1);

/**
 * Cross-candidate integration: installs the committed HEAD of this package and of a gouveatech/session checkout
 * (both as version 0.1.1, from `git archive`, honouring export-ignore) in a fresh Composer project together with
 * the published Core, HTTP, MVC, Authentication, Authorization, Multitenant, DataLayer, Persistence, Cache and
 * Encryption releases from Packagist, then runs scripts/fixtures/session-integration-smoke.php with the default
 * and the authoritative class map autoloader.
 * Usage: php scripts/session-integration.php <path to a gouveatech/session checkout>
 */

require __DIR__ . '/support.php';

$root = dirname(__DIR__);
$sessionRoot = $argv[1] ?? '';
if ($sessionRoot === '' || !is_file($sessionRoot . '/composer.json')) {
    failCheck('Usage: php scripts/session-integration.php <path to a gouveatech/session checkout>');
}

$work = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'gt-security-session-' . bin2hex(random_bytes(4));
if (!mkdir($work . DIRECTORY_SEPARATOR . 'app', 0700, true)) {
    failCheck('Could not create the consumer directory.');
}
// failCheck() exits, which skips finally blocks; shutdown functions still run.
register_shutdown_function(static function () use ($work): void {
    if (is_dir($work)) {
        removeTree($work);
    }
});

try {
    $repositories = [];
    foreach (['security' => $root, 'session' => $sessionRoot] as $label => $directory) {
        $zip = $work . DIRECTORY_SEPARATOR . $label . '.zip';
        [$code, $out] = runCommand(['git', 'archive', '--format=zip', '--prefix=' . $label . '/', '--output=' . $zip, 'HEAD'], $directory);
        if ($code !== 0 || !is_file($zip)) {
            failCheck("git archive of {$label} failed", $out);
        }
        $metadata = json_decode((string) file_get_contents($directory . '/composer.json'), true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($metadata) || !is_string($metadata['name'] ?? null)) {
            failCheck("{$label}/composer.json is not a package definition");
        }
        $repositories[] = ['type' => 'package', 'package' => [
            'name' => $metadata['name'],
            'version' => '0.1.1',
            'dist' => ['type' => 'zip', 'url' => $zip],
            'require' => $metadata['require'],
            'autoload' => $metadata['autoload'],
        ]];
    }

    $consumer = [
        'name' => 'consumer/security-session-integration',
        'repositories' => $repositories,
        'require' => [
            'gouveatech/security' => '0.1.1',
            'gouveatech/session' => '0.1.1',
            'gouveatech/authentication' => '^0.1.1',
            'gouveatech/authorization' => '^0.1.0',
            'gouveatech/cache' => '^0.1.0',
            'gouveatech/core' => '^0.1.0',
            'gouveatech/datalayer' => '^0.2.0',
            'gouveatech/encryption' => '^0.1.0',
            'gouveatech/http' => '^0.1.0',
            'gouveatech/multitenant' => '^0.1.0',
            'gouveatech/mvc' => '^0.1.0',
            'gouveatech/persistence' => '^0.2.0',
            'nyholm/psr7' => '^1.8.2',
        ],
        'minimum-stability' => 'stable',
        'prefer-stable' => true,
        'config' => ['allow-plugins' => false],
    ];
    file_put_contents($work . '/app/composer.json', json_encode($consumer, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
    [$code, $out] = runCommand([composerBinary(), 'install', '--no-interaction', '--no-progress', '--prefer-dist'], $work . '/app');
    if ($code !== 0) {
        failCheck('consumer install failed', $out);
    }
    [$code, $out] = runCommand([composerBinary(), 'show', '--format=json'], $work . '/app');
    $installed = json_decode($out, true);
    if ($code === 0 && is_array($installed) && is_array($installed['installed'] ?? null)) {
        foreach ($installed['installed'] as $package) {
            $name = is_array($package) ? ($package['name'] ?? null) : null;
            $version = is_array($package) ? ($package['version'] ?? null) : null;
            if (is_string($name) && str_starts_with($name, 'gouveatech/')) {
                echo 'installed ', $name, ' ', is_string($version) ? $version : '?', "\n";
            }
        }
    }

    copy(__DIR__ . '/fixtures/session-integration-smoke.php', $work . '/app/smoke.php');
    foreach (['default' => [], 'authoritative' => ['--classmap-authoritative']] as $mode => $flags) {
        [$code, $out] = runCommand([composerBinary(), 'dump-autoload', '--no-interaction', ...$flags], $work . '/app');
        if ($code !== 0) {
            failCheck("dump-autoload ({$mode}) failed", $out);
        }
        [$code, $out] = runCommand([PHP_BINARY, '-d', 'display_errors=stderr', '-d', 'error_reporting=-1', $work . '/app/smoke.php'], $work . '/app');
        foreach (['Warning:', 'Deprecated:', 'Notice:', 'Fatal error'] as $forbidden) {
            if (str_contains($out, $forbidden)) {
                failCheck("integration smoke ({$mode}): forbidden text in the output: {$forbidden}", $out);
            }
        }
        if ($code !== 0 || !str_contains($out, 'session integration ok')) {
            failCheck("integration smoke ({$mode}) failed", $out);
        }
        echo $mode === 'default' ? $out : '', "ok  integration smoke ({$mode} autoloader)\n";
    }
} finally {
    removeTree($work);
}
echo "session integration passed\n";
