<?php

declare(strict_types=1);

/**
 * Installs the committed HEAD alone (no PSR packages) and checks that everything that does not need PSR works,
 * while the middleware example reports the missing packages instead of failing with a fatal error.
 * Usage: php scripts/minimal-check.php
 */

require __DIR__ . '/support.php';

$root = dirname(__DIR__);
[$work, $app] = installConsumer($root, 'minimal', []);
$installed = $app . '/vendor/gouveatech/security';
assertDistributedFiles($installed);

try {
    foreach (['psr/http-message', 'psr/http-server-middleware', 'nyholm/psr7'] as $optional) {
        if (is_dir($app . '/vendor/' . $optional)) {
            failCheck('optional package installed in the minimal consumer: ' . $optional);
        }
    }
    runExamples($app, $installed, [
        [['examples/csrf-middleware.php'], 64, ['needs nyholm/psr7']],
        [['examples/signed-urls.php'], 0, ['valid for the same tenant and purpose: valid']],
        [['examples/csrf-session.php'], 0, []],
        [['examples/hmac.php'], 0, []],
        [['examples/tokens.php'], 0, []],
    ]);
} finally {
    removeTree($work);
}
echo "minimal check passed\n";
