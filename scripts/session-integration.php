<?php

declare(strict_types=1);

/**
 * Cross-candidate integration: installs the committed HEAD of this package and the pinned gouveatech/session commit
 * (both as version 0.1.1, from `git archive`, honouring export-ignore) in a fresh Composer project together with
 * the published Core, HTTP, MVC, Authentication, Authorization, Multitenant, DataLayer, Persistence, Cache and
 * Encryption and Form Builder releases from Packagist, then runs scripts/fixtures/session-integration-smoke.php with the default
 * and the authoritative class map autoloader.
 * Usage: php scripts/session-integration.php <path to a gouveatech/session checkout> <pinned full commit SHA>
 */

require __DIR__ . '/support.php';

$root = dirname(__DIR__);
$sessionRoot = $argv[1] ?? '';
const SESSION_CANDIDATE_SHA = '12b3f964befa51eaf31ab8ce37993c92666e236f';
$sessionSha = $argv[2] ?? '';
if ($sessionRoot === '' || !is_dir($sessionRoot) || preg_match('/\A[0-9a-f]{40}\z/D', $sessionSha) !== 1) {
    failCheck('Usage: php scripts/session-integration.php <path to a gouveatech/session checkout> <pinned full commit SHA>');
}
if ($sessionSha !== SESSION_CANDIDATE_SHA) {
    failCheck('The supplied Session commit does not match the audit-approved candidate SHA.');
}
[$code, $sessionCommit] = runCommand(['git', 'rev-parse', '--verify', $sessionSha . '^{commit}'], $sessionRoot);
if ($code !== 0 || trim($sessionCommit) !== $sessionSha) {
    failCheck('The pinned Session candidate commit is not available in the supplied checkout.', $sessionCommit);
}
[$code, $securityCommit] = runCommand(['git', 'rev-parse', '--verify', 'HEAD'], $root);
if ($code !== 0 || preg_match('/\A[0-9a-f]{40}\z/D', trim($securityCommit)) !== 1) {
    failCheck('The Security candidate commit could not be resolved.', $securityCommit);
}
$securitySha = trim($securityCommit);
echo 'pinned Session candidate ', $sessionSha, "\n";
echo 'Security candidate ', $securitySha, "\n";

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
    foreach (['security' => [$root, $securitySha], 'session' => [$sessionRoot, $sessionSha]] as $label => [$directory, $commit]) {
        $zip = $work . DIRECTORY_SEPARATOR . $label . '.zip';
        [$code, $out] = runCommand(['git', 'archive', '--format=zip', '--prefix=' . $label . '/', '--output=' . $zip, $commit], $directory);
        if ($code !== 0 || !is_file($zip)) {
            failCheck("git archive of {$label} failed", $out);
        }
        [$code, $metadataJson] = runCommand(['git', 'show', $commit . ':composer.json'], $directory);
        if ($code !== 0) {
            failCheck("composer.json for {$label} candidate commit could not be read", $metadataJson);
        }
        $metadata = json_decode($metadataJson, true, 512, JSON_THROW_ON_ERROR);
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
            'gouveatech/form-builder' => '^0.1.0',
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
    $lockContent = file_get_contents($work . '/app/composer.lock');
    if (!is_string($lockContent)) {
        failCheck('The integrated consumer lock file is missing.');
    }
    $lock = json_decode($lockContent, true, 512, JSON_THROW_ON_ERROR);
    if (!is_array($lock)) {
        failCheck('The integrated consumer lock file is invalid.');
    }
    $lockedPackages = [];
    foreach (['packages', 'packages-dev'] as $section) {
        $packages = $lock[$section] ?? [];
        if (!is_array($packages)) {
            failCheck('The integrated consumer lock file has an invalid package list.');
        }
        foreach ($packages as $package) {
            if (!is_array($package) || !is_string($package['name'] ?? null) || !is_string($package['version'] ?? null)) {
                continue;
            }
            $name = $package['name'];
            $version = $package['version'];
            $lockedPackages[$name] = $package;
            if (str_starts_with($name, 'gouveatech/') && preg_match('/(?:^|[.-])(?:dev|alpha|beta|rc)(?:[.-]|$)/i', $version) === 1) {
                failCheck('A non-stable GouveaTech dependency was resolved: ' . $name . ' ' . $version);
            }
        }
    }
    foreach (['gouveatech/authentication' => '0.1.1', 'gouveatech/form-builder' => '0.1.0'] as $name => $expectedVersion) {
        $package = $lockedPackages[$name] ?? null;
        if (!is_array($package) || ltrim($package['version'], 'v') !== $expectedVersion) {
            failCheck('The integrated consumer did not resolve the expected public stable version: ' . $name);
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
            failCheck('The public source/dist references for ' . $name . ' are missing or inconsistent.');
        }
        echo 'installed ', $name, ' ', $package['version'], ' from Packagist ZIP ', $dist['reference'], "\n";
    }
    [$code, $out] = runCommand([composerBinary(), 'audit', '--locked'], $work . '/app');
    if ($code !== 0) {
        failCheck('integrated consumer Composer audit failed', $out);
    }
    echo "ok  integrated consumer Composer audit\n";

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

        $formBuilderExample = $work . '/app/vendor/gouveatech/form-builder/examples/quickstart.php';
        if (!is_file($formBuilderExample)) {
            failCheck('The public Form Builder quickstart is missing from the Composer consumer.');
        }
        [$code, $out] = runCommand([PHP_BINARY, '-d', 'display_errors=stderr', '-d', 'error_reporting=-1', $formBuilderExample], $work . '/app');
        if ($code !== 0 || !str_contains($out, 'rendered:') || !str_contains($out, 'valid submission: Valid')) {
            failCheck("public Form Builder quickstart ({$mode} autoloader) failed", $out);
        }
        echo "ok  public Form Builder quickstart ({$mode} autoloader)\n";
    }
} finally {
    removeTree($work);
}
echo "session integration passed\n";
