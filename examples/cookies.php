<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use GouveaTech\Security\Http\CookieOptions;

$options = new CookieOptions(
    expires: time() + 3600,
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite: 'Lax',
);

echo json_encode($options->toArray(), JSON_THROW_ON_ERROR) . PHP_EOL;
