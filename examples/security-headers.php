<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use GouveaTech\Security\Http\SecurityHeaders;

$headers = SecurityHeaders::recommended()
    ->withContentSecurityPolicy("default-src 'self'; object-src 'none'; base-uri 'self'")
    ->withStrictTransportSecurity(31536000);

// The application decides when and how to send these values.
foreach ($headers->toArray() as $name => $value) {
    echo $name . ': ' . $value . PHP_EOL;
}
