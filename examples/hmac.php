<?php

declare(strict_types=1);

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

use GouveaTech\Security\Crypto\Hmac;

$key = random_bytes(Hmac::MIN_KEY_BYTES);
$message = 'synthetic payload';
$signature = Hmac::sign('sha256', $message, $key);

echo 'signature verified: ' . (Hmac::verify('sha256', $message, $signature, $key) ? 'yes' : 'no') . PHP_EOL;
echo 'tampered payload verified: ' . (Hmac::verify('sha256', $message . ' changed', $signature, $key) ? 'yes' : 'no') . PHP_EOL;
