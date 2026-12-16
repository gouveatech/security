<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use GouveaTech\Security\Crypto\Hmac;

$key = random_bytes(Hmac::MIN_KEY_BYTES);
$message = 'synthetic payload';
$signature = Hmac::sign('sha256', $message, $key);

echo 'signature verified: ' . (Hmac::verify('sha256', $message, $signature, $key) ? 'yes' : 'no') . PHP_EOL;
echo 'tampered payload verified: ' . (Hmac::verify('sha256', $message . ' changed', $signature, $key) ? 'yes' : 'no') . PHP_EOL;
