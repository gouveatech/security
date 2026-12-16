<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use GouveaTech\Security\Csrf\CsrfProtector;
use GouveaTech\Security\Csrf\NativeSessionCsrfTokenStore;

if (!function_exists('session_start') || !defined('PHP_SESSION_ACTIVE')) {
    fwrite(STDERR, "This example requires ext-session.\n");
    exit(0);
}

// The application starts the session; the library never starts it implicitly.
if (session_status() !== PHP_SESSION_ACTIVE) {
    session_save_path(sys_get_temp_dir());
    if (!session_start(['use_cookies' => 0])) {
        throw new RuntimeException('Could not start the example session.');
    }
}

$csrf = new CsrfProtector(new NativeSessionCsrfTokenStore());
$token = $csrf->issueToken();

echo 'issued token accepted: ' . ($csrf->verify($token) ? 'yes' : 'no') . PHP_EOL;
echo 'missing token accepted: ' . ($csrf->verify(null) ? 'yes' : 'no') . PHP_EOL;

$csrf->invalidate();
if (session_status() === PHP_SESSION_ACTIVE) {
    session_destroy();
    session_id('');
}
