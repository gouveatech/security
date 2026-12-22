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

use GouveaTech\Security\Http\SecurityHeaders;

$headers = SecurityHeaders::recommended()
    ->withContentSecurityPolicy("default-src 'self'; object-src 'none'; base-uri 'self'")
    ->withStrictTransportSecurity(31536000);

// The application decides when and how to send these values.
foreach ($headers->toArray() as $name => $value) {
    echo $name . ': ' . $value . PHP_EOL;
}
