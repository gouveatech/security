<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use GouveaTech\Security\Password\PasswordHasher;

$hasher = new PasswordHasher();
$syntheticPassword = 'synthetic-example-password';
$passwordHash = $hasher->hash($syntheticPassword);

echo 'password verified: ' . ($hasher->verify($syntheticPassword, $passwordHash) ? 'yes' : 'no') . PHP_EOL;
echo 'rehash required: ' . ($hasher->needsRehash($passwordHash) ? 'yes' : 'no') . PHP_EOL;
echo 'Argon2id available: ' . (PasswordHasher::argon2idAvailable() ? 'yes' : 'no') . PHP_EOL;
