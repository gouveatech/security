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

use GouveaTech\Security\Password\PasswordHasher;

$hasher = new PasswordHasher();
$syntheticPassword = 'synthetic-example-password';
$passwordHash = $hasher->hash($syntheticPassword);

echo 'password verified: ' . ($hasher->verify($syntheticPassword, $passwordHash) ? 'yes' : 'no') . PHP_EOL;
echo 'rehash required: ' . ($hasher->needsRehash($passwordHash) ? 'yes' : 'no') . PHP_EOL;
echo 'Argon2id available: ' . (PasswordHasher::argon2idAvailable() ? 'yes' : 'no') . PHP_EOL;
