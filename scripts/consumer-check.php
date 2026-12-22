<?php

declare(strict_types=1);

/**
 * Installs the committed HEAD as a consumer would, with a PSR-7/PSR-17 implementation and the PSR-15 interfaces
 * from Packagist, checks the distributed files, and runs every example from vendor/gouveatech/security with the
 * default and the authoritative class map autoloader.
 * Usage: php scripts/consumer-check.php
 */

require __DIR__ . '/support.php';

$root = dirname(__DIR__);
[$work, $app] = installConsumer($root, 'consumer', [
    'nyholm/psr7' => '^1.8.2',
    'psr/http-server-middleware' => '^1.0',
]);
$installed = $app . '/vendor/gouveatech/security';
assertDistributedFiles($installed);

try {
    runExamples($app, $installed, [
        [['examples/csrf-middleware.php'], 0, ['POST with the token: 200', 'POST without a token: 403', 'preflight from another site: 403']],
        [['examples/signed-urls.php'], 0, ['valid for the same tenant and purpose: valid', 'another tenant: invalid_signature', 'after expiry: expired']],
        [['examples/csrf-session.php'], 0, []],
        [['examples/cookies.php'], 0, []],
        [['examples/hmac.php'], 0, []],
        [['examples/password-hashing.php'], 0, []],
        [['examples/security-headers.php'], 0, []],
        [['examples/tokens.php'], 0, []],
    ]);
} finally {
    removeTree($work);
}
echo "consumer check passed\n";
