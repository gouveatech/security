<?php

declare(strict_types=1);

namespace GouveaTech\Security\Tests\Unit\SignedUrl;

use GouveaTech\Security\SignedUrl\SigningKey;
use GouveaTech\Security\SignedUrl\SigningKeyring;
use GouveaTech\Security\SignedUrl\UrlSigner;
use GouveaTech\Security\SignedUrl\VerificationStatus;
use GouveaTech\Security\Tests\Support\FixedClock;
use InvalidArgumentException;
use LogicException;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class UrlSignerTest extends TestCase
{
    private FixedClock $clock;
    private SigningKey $key;
    private UrlSigner $signer;

    protected function setUp(): void
    {
        $this->clock = new FixedClock();
        $this->key = new SigningKey('k2026', str_repeat("\x01", 32));
        $this->signer = new UrlSigner(new SigningKeyring($this->key), $this->clock);
    }

    public function testSignedUrlVerifiesUntilItExpires(): void
    {
        $url = $this->signer->sign('/invoices/42/download?format=pdf', 'invoice.download', 300);

        self::assertMatchesRegularExpression('~\A/invoices/42/download\?format=pdf&gt_exp=1800000300&gt_kid=k2026&gt_sig=[A-Za-z0-9_-]{43}\z~', $url);
        self::assertSame(VerificationStatus::Valid, $this->signer->verify($url, 'invoice.download'));
        self::assertTrue($this->signer->verify($url, 'invoice.download')->isValid(), 'A signed URL is reusable until it expires.');
        $this->clock->advance(299);
        self::assertSame(VerificationStatus::Valid, $this->signer->verify($url, 'invoice.download'));
        $this->clock->advance(1);
        self::assertSame(VerificationStatus::Expired, $this->signer->verify($url, 'invoice.download'));
        self::assertSame(VerificationStatus::InvalidSignature, $this->signer->verify(str_replace('format=pdf', 'format=csv', $url), 'invoice.download'), 'Expiry is reported only for authentic URLs.');
    }

    public function testTamperingWithAnyPartBreaksTheSignature(): void
    {
        $url = $this->signer->sign('/files/7?size=small&lang=pt', 'file.read', 300);
        $tampered = [
            str_replace('/files/7', '/files/8', $url),
            str_replace('size=small', 'size=large', $url),
            str_replace('&lang=pt', '', $url),
            str_replace('?size=small', '?size=small&extra=1', $url),
            str_replace('gt_exp=1800000300', 'gt_exp=1900000300', $url),
            substr($url, 0, -1) . (str_ends_with($url, 'A') ? 'B' : 'A'),
        ];
        foreach ($tampered as $candidate) {
            self::assertSame(VerificationStatus::InvalidSignature, $this->signer->verify($candidate, 'file.read'), $candidate);
        }
    }

    public function testParameterOrderDoesNotMatterButEveryParameterIsSigned(): void
    {
        $url = $this->signer->sign('/report?b=2&a=1', 'report.view', 60);
        if (preg_match('/gt_exp=(\d+)&gt_kid=k2026&gt_sig=([A-Za-z0-9_-]{43})\z/', $url, $match) !== 1) {
            self::fail('Unexpected signed URL layout.');
        }
        $reordered = '/report?gt_sig=' . $match[2] . '&a=1&gt_kid=k2026&b=2&gt_exp=' . $match[1];

        self::assertSame(VerificationStatus::Valid, $this->signer->verify($reordered, 'report.view'));
    }

    public function testPurposeTenantAndMethodAreBound(): void
    {
        $url = $this->signer->sign('/exports/9', 'export.download', 300, 'GET', 'tenant-acme');

        self::assertSame(VerificationStatus::Valid, $this->signer->verify($url, 'export.download', 'GET', 'tenant-acme'));
        self::assertSame(VerificationStatus::InvalidSignature, $this->signer->verify($url, 'export.delete', 'GET', 'tenant-acme'));
        self::assertSame(VerificationStatus::InvalidSignature, $this->signer->verify($url, 'export.download', 'GET', 'tenant-globex'));
        self::assertSame(VerificationStatus::InvalidSignature, $this->signer->verify($url, 'export.download', 'GET'));
        self::assertSame(VerificationStatus::InvalidSignature, $this->signer->verify($url, 'export.download', 'POST', 'tenant-acme'));

        $longest = 'text:' . str_repeat('t', 128);
        self::assertSame(VerificationStatus::Valid, $this->signer->verify($this->signer->sign('/exports/9', 'p', 60, 'GET', $longest), 'p', 'GET', $longest), 'The longest Multitenant canonical ID fits.');

        $untenanted = $this->signer->sign('/exports/9', 'export.download', 300);
        self::assertSame(VerificationStatus::InvalidSignature, $this->signer->verify($untenanted, 'export.download', 'GET', 'tenant-acme'));
    }

    public function testHostBindingSignsSchemeAndHost(): void
    {
        $url = $this->signer->sign('https://files.example.test/a/b?x=1', 'file.read', 300, bindHost: true);

        self::assertStringContainsString('&gt_h=1&', $url);
        self::assertSame(VerificationStatus::Valid, $this->signer->verify($url, 'file.read'));
        self::assertSame(VerificationStatus::InvalidSignature, $this->signer->verify(str_replace('files.example.test', 'evil.example.test', $url), 'file.read'));
        self::assertSame(VerificationStatus::InvalidSignature, $this->signer->verify(str_replace('https://', 'http://', $url), 'file.read'));
        self::assertSame(VerificationStatus::Malformed, $this->signer->verify(substr($url, strlen('https://files.example.test')), 'file.read'), 'A host-bound URL needs its host.');
        self::assertSame(VerificationStatus::InvalidSignature, $this->signer->verify(str_replace('&gt_h=1', '', $url), 'file.read'), 'Removing the binding changes the signed text.');

        $unbound = $this->signer->sign('https://files.example.test/a/b?x=1', 'file.read', 300);
        self::assertSame(VerificationStatus::Valid, $this->signer->verify(str_replace('files.example.test', 'cdn.example.test', $unbound), 'file.read'), 'Unbound URLs do not sign the host.');
        self::assertSame(VerificationStatus::InvalidSignature, $this->signer->verify($unbound . '&gt_h=1', 'file.read'), 'Adding a binding changes the signed text.');
    }

    public function testKeyRotation(): void
    {
        $old = $this->signer->sign('/a', 'p', 300);
        $newKey = new SigningKey('k2027', str_repeat("\x02", 32));
        $rotated = new UrlSigner(new SigningKeyring($newKey, $this->key), $this->clock);
        $fresh = $rotated->sign('/a', 'p', 300);

        self::assertStringContainsString('gt_kid=k2027', $fresh);
        self::assertSame(VerificationStatus::Valid, $rotated->verify($old, 'p'), 'Previous keys still verify.');
        self::assertSame(VerificationStatus::Valid, $rotated->verify($fresh, 'p'));

        $retired = new UrlSigner(new SigningKeyring($newKey), $this->clock);
        self::assertSame(VerificationStatus::UnknownKey, $retired->verify($old, 'p'));
        self::assertSame(VerificationStatus::InvalidSignature, $retired->verify(substr($fresh, 0, -43) . substr($old, -43), 'p'), 'A signature of another key does not transfer.');
        self::assertSame(VerificationStatus::UnknownKey, $this->signer->verify(str_replace('gt_kid=k2026', 'gt_kid=k1999', $old), 'p'));
    }

    /** @return iterable<string, array{string}> */
    public static function malformedUrls(): iterable
    {
        $sig = str_repeat('A', 43);
        $suffix = 'gt_exp=1800000300&gt_kid=k2026&gt_sig=' . $sig;
        yield 'no signature' => ['/a?x=1'];
        yield 'duplicate parameter' => ['/a?x=1&x=2&' . $suffix];
        yield 'duplicate after decoding' => ['/a?x!=1&x%21=2&' . $suffix];
        yield 'duplicate signature' => ['/a?' . $suffix . '&gt_sig=' . $sig];
        yield 'duplicate expiry' => ['/a?gt_exp=1&' . $suffix];
        yield 'unknown reserved parameter' => ['/a?gt_x=1&' . $suffix];
        yield 'array parameter' => ['/a?x%5B%5D=1&' . $suffix];
        yield 'dotted name PHP rewrites' => ['/a?x.y=1&' . $suffix];
        yield 'plus in query' => ['/a?q=a+b&' . $suffix];
        yield 'value-less parameter' => ['/a?flag&' . $suffix];
        yield 'empty pair' => ['/a?x=1&&' . $suffix];
        yield 'empty name' => ['/a?=1&' . $suffix];
        yield 'fragment' => ['/a?' . $suffix . '#frag'];
        yield 'encoded unreserved' => ['/%61?' . $suffix];
        yield 'lower-case escape' => ['/a%2f?' . $suffix];
        yield 'encoded slash in path' => ['/a%2Fb?' . $suffix];
        yield 'encoded backslash' => ['/a%5Cb?' . $suffix];
        yield 'double-encoded path delimiters' => ['/a%252F..%252Fadmin?' . $suffix];
        yield 'double-encoded query delimiters' => ['/a?q=x%2526gt_sig%253Dfake&' . $suffix];
        yield 'encoded control' => ['/a%00?' . $suffix];
        yield 'invalid escape' => ['/a%zz?' . $suffix];
        yield 'dot segment' => ['/a/../b?' . $suffix];
        yield 'single dot segment' => ['/a/./b?' . $suffix];
        yield 'backslash' => ['/a\\b?' . $suffix];
        yield 'space' => ['/a b?' . $suffix];
        yield 'non-ascii' => ["/caf\u{e9}?" . $suffix];
        yield 'protocol-relative' => ['//evil.test/a?' . $suffix];
        yield 'relative path' => ['a?' . $suffix];
        yield 'other scheme' => ['ftp://a.test/a?' . $suffix];
        yield 'upper-case host' => ['https://A.test/a?' . $suffix];
        yield 'userinfo' => ['https://u@a.test/a?' . $suffix];
        yield 'default port' => ['https://a.test:443/a?' . $suffix];
        yield 'no path' => ['https://a.test?' . $suffix];
        yield 'expiry with leading zero' => ['/a?gt_exp=01800000300&gt_kid=k2026&gt_sig=' . $sig];
        yield 'negative expiry' => ['/a?gt_exp=-1&gt_kid=k2026&gt_sig=' . $sig];
        yield 'short signature' => ['/a?gt_exp=1800000300&gt_kid=k2026&gt_sig=abc'];
        yield 'host flag with other value' => ['https://a.test/a?gt_h=0&' . $suffix];
        yield 'host flag on relative URL' => ['/a?gt_h=1&' . $suffix];
        yield 'too long' => ['/a?x=' . str_repeat('y', UrlSigner::MAX_URL_LENGTH) . '&' . $suffix];
        yield 'empty query' => ['/a?'];
    }

    #[DataProvider('malformedUrls')]
    public function testAmbiguousOrMalformedUrlsAreRefused(string $url): void
    {
        self::assertSame(VerificationStatus::Malformed, $this->signer->verify($url, 'p'));
    }

    /** @return iterable<string, array{string}> */
    public static function unsignableUrls(): iterable
    {
        yield 'reserved parameter' => ['/a?gt_exp=1'];
        yield 'fragment' => ['/a#x'];
        yield 'duplicate' => ['/a?x=1&x=2'];
        yield 'dot segment' => ['/a/../b'];
        yield 'protocol-relative' => ['//evil.test/a'];
    }

    #[DataProvider('unsignableUrls')]
    public function testNonCanonicalUrlsAreNotSigned(string $url): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->signer->sign($url, 'p', 60);
    }

    public function testInvalidScopesAndLifetimesAreRefused(): void
    {
        $cases = [
            fn () => $this->signer->sign('/a', 'Upper', 60),
            fn () => $this->signer->sign('/a', '', 60),
            fn () => $this->signer->sign('/a', "p\n", 60),
            fn () => $this->signer->sign('/a', 'p', 0),
            fn () => $this->signer->sign('/a', 'p', UrlSigner::MAX_TTL_SECONDS + 1),
            fn () => $this->signer->sign('/a', 'p', 60, 'get'),
            fn () => $this->signer->sign('/a', 'p', 60, 'GET', "t\n"),
            fn () => $this->signer->sign('/a', 'p', 60, 'GET', ''),
            fn () => $this->signer->sign('/a', 'p', 60, bindHost: true),
            fn () => $this->signer->verify('/a', 'p', 'GET', str_repeat('t', 256)),
        ];
        foreach ($cases as $index => $case) {
            try {
                $case();
                self::fail('Case ' . $index . ' was accepted.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testCanonicalEncodingsAreAccepted(): void
    {
        $url = $this->signer->sign('https://a.test:8443/caf%C3%A9/x;y=1?name=Jos%C3%A9%20Silva&path=/a/b&q=%2B1', 'p', 60, bindHost: true);
        self::assertSame(VerificationStatus::Valid, $this->signer->verify($url, 'p'));
    }

    public function testPsrRequestVerificationUsesTheRequestMethod(): void
    {
        $url = $this->signer->sign('https://a.test/items/5', 'item.delete', 60, 'DELETE');
        $psr17 = new Psr17Factory();

        self::assertSame(VerificationStatus::Valid, $this->signer->verifyRequest($psr17->createServerRequest('DELETE', $url), 'item.delete'));
        self::assertSame(VerificationStatus::InvalidSignature, $this->signer->verifyRequest($psr17->createServerRequest('GET', $url), 'item.delete'));
    }

    public function testKeysValidateAndNeverRevealTheirSecret(): void
    {
        self::assertStringNotContainsString(str_repeat("\x01", 32), var_export($this->key, true));
        self::assertStringNotContainsString(str_repeat("\x01", 32), print_r($this->key, true));
        ob_start();
        var_dump($this->key);
        self::assertStringNotContainsString(str_repeat("\x01", 32), (string) ob_get_clean());
        try {
            serialize($this->key);
            self::fail('A signing key was serialized.');
        } catch (LogicException) {
            $this->addToAssertionCount(1);
        }
        foreach ([fn () => new SigningKey('bad id', str_repeat('x', 32)), fn () => new SigningKey('k', 'short'), fn () => new SigningKeyring($this->key, $this->key)] as $case) {
            try {
                $case();
                self::fail('An invalid key was accepted.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }
}
