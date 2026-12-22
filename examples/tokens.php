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

use GouveaTech\Security\Token\TokenGenerator;

$tokens = new TokenGenerator();
$hex = $tokens->hex();
$urlSafe = $tokens->urlSafe();
$opaqueId = $tokens->opaqueId();

echo 'hex characters: ' . strlen($hex) . PHP_EOL;
echo 'URL-safe characters: ' . strlen($urlSafe) . PHP_EOL;
echo 'opaque ID characters: ' . strlen($opaqueId) . PHP_EOL;
echo 'token comparison: ' . (TokenGenerator::matches($urlSafe, $urlSafe) ? 'match' : 'no match') . PHP_EOL;
