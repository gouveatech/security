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

use GouveaTech\Security\Http\CookieOptions;

$options = new CookieOptions(
    expires: time() + 3600,
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite: 'Lax',
);

echo json_encode($options->toArray(), JSON_THROW_ON_ERROR) . PHP_EOL;
