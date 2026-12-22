<?php

declare(strict_types=1);

/*
 * Signed download link with synthetic data: purpose, tenant, method, host binding, expiry and key rotation.
 * Run: php examples/signed-urls.php
 */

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

use GouveaTech\Security\Clock\ClockInterface;
use GouveaTech\Security\SignedUrl\SigningKey;
use GouveaTech\Security\SignedUrl\SigningKeyring;
use GouveaTech\Security\SignedUrl\UrlSigner;

$clock = new class () implements ClockInterface {
    public int $now = 1_800_000_000;

    public function now(): int
    {
        return $this->now;
    }
};

// Keys come from configuration in a real application; these are random and synthetic.
$current = new SigningKey('2026-12', random_bytes(32));
$signer = new UrlSigner(new SigningKeyring($current), $clock);
$url = $signer->sign('https://files.example.test/invoices/42?format=pdf', 'invoice.download', 600, 'GET', 'tenant-acme', bindHost: true);
echo 'signed link: ', $url, PHP_EOL;
echo 'valid for the same tenant and purpose: ', $signer->verify($url, 'invoice.download', 'GET', 'tenant-acme')->value, PHP_EOL;
echo 'another tenant: ', $signer->verify($url, 'invoice.download', 'GET', 'tenant-globex')->value, PHP_EOL;
echo 'another purpose: ', $signer->verify($url, 'invoice.delete', 'GET', 'tenant-acme')->value, PHP_EOL;
echo 'another method: ', $signer->verify($url, 'invoice.download', 'POST', 'tenant-acme')->value, PHP_EOL;
echo 'changed invoice: ', $signer->verify(str_replace('/42', '/43', $url), 'invoice.download', 'GET', 'tenant-acme')->value, PHP_EOL;
echo 'duplicated parameter: ', $signer->verify(str_replace('?format=pdf', '?format=pdf&format=csv', $url), 'invoice.download', 'GET', 'tenant-acme')->value, PHP_EOL;

$rotated = new UrlSigner(new SigningKeyring(new SigningKey('2027-01', random_bytes(32)), $current), $clock);
echo 'old link after rotation: ', $rotated->verify($url, 'invoice.download', 'GET', 'tenant-acme')->value, PHP_EOL;

$clock->now += 601;
echo 'after expiry: ', $signer->verify($url, 'invoice.download', 'GET', 'tenant-acme')->value, PHP_EOL;
