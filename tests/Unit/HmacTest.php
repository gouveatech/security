<?php

declare(strict_types=1);

namespace GouveaTech\Security\Tests\Unit;

use GouveaTech\Security\Crypto\Hmac;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

final class HmacTest extends TestCase
{
    public function testHmacAuthenticatesTheExactMessageAndKey(): void
    {
        $message = 'synthetic message';
        $key = str_repeat("\xA5", Hmac::MIN_KEY_BYTES);
        $signature = Hmac::sign('sha256', $message, $key);

        self::assertTrue(Hmac::verify('sha256', $message, $signature, $key));
        self::assertFalse(Hmac::verify('sha256', $message . ' changed', $signature, $key));
        self::assertFalse(Hmac::verify('sha256', $message, $signature, str_repeat("\xA4", Hmac::MIN_KEY_BYTES)));
        self::assertFalse(Hmac::verify('sha256', $message, 'malformed signature', $key));
        self::assertFalse(Hmac::verify('sha256', $message, str_repeat('A', 1_000_000), $key));
    }

    public function testSupportedAlgorithmsAreExplicitAndSha1Md5AreRejected(): void
    {
        $key = str_repeat('k', Hmac::MIN_KEY_BYTES);

        foreach (['sha256', 'sha384', 'sha512'] as $algorithm) {
            $signature = Hmac::sign($algorithm, 'payload', $key);
            self::assertTrue(Hmac::verify($algorithm, 'payload', $signature, $key));
        }

        foreach (['md5', 'sha1', 'unknown'] as $algorithm) {
            try {
                Hmac::sign($algorithm, 'payload', $key);
                self::fail('A disallowed HMAC algorithm was accepted.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testWeakKeysAreRejected(): void
    {
        try {
            Hmac::sign('sha256', 'payload', str_repeat('k', Hmac::MIN_KEY_BYTES - 1));
            self::fail('A key below the minimum length was accepted.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('HMAC keys must contain at least 32 bytes.', $exception->getMessage());
        }
    }
}
