<?php

declare(strict_types=1);

namespace GouveaTech\Security\Tests\Unit;

use GouveaTech\Security\Csrf\CsrfProtector;
use GouveaTech\Security\Tests\Support\InMemoryCsrfTokenStore;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

final class CsrfProtectorTest extends TestCase
{
    public function testOpenFormsRemainValidAcrossIssuanceAndRotation(): void
    {
        $protector = new CsrfProtector(new InMemoryCsrfTokenStore());
        $firstForm = $protector->issueToken();
        $secondForm = $protector->issueToken();

        self::assertTrue($protector->verify($firstForm));
        self::assertTrue($protector->verify($secondForm));
        self::assertTrue($protector->verify($firstForm), 'Verification must not consume a token.');

        $rotated = $protector->rotate();
        self::assertTrue($protector->verify($firstForm));
        self::assertTrue($protector->verify($secondForm));
        self::assertTrue($protector->verify($rotated));
    }

    public function testAbsentMalformedAndExpiredTokensFailClosed(): void
    {
        $store = new InMemoryCsrfTokenStore();
        $protector = new CsrfProtector($store);
        $expired = $protector->issueToken();
        $store->seed([$expired => time() - 1]);

        self::assertFalse($protector->verify(null));
        self::assertFalse($protector->verify(['token']));
        self::assertFalse($protector->verify('malformed'));
        self::assertFalse($protector->verify(str_repeat('A', 42) . 'B'));
        self::assertFalse($protector->verify($expired));
    }

    public function testInvalidationClearsAllTokens(): void
    {
        $store = new InMemoryCsrfTokenStore();
        $protector = new CsrfProtector($store);
        $first = $protector->issueToken();
        $second = $protector->issueToken();

        $protector->invalidate();

        self::assertFalse($protector->verify($first));
        self::assertFalse($protector->verify($second));
        self::assertSame([], $store->all());
    }

    public function testConfiguredCapacityEvictsOldestOnlyWhenFull(): void
    {
        $protector = new CsrfProtector(new InMemoryCsrfTokenStore(), maxTokens: 2);
        $first = $protector->issueToken();
        $second = $protector->issueToken();

        self::assertTrue($protector->verify($first));
        self::assertTrue($protector->verify($second));

        $third = $protector->issueToken();
        self::assertFalse($protector->verify($first));
        self::assertTrue($protector->verify($second));
        self::assertTrue($protector->verify($third));
    }

    public function testLifetimeAndCapacityLimitsAreValidated(): void
    {
        foreach ([0, CsrfProtector::MAX_TTL_SECONDS + 1] as $ttl) {
            try {
                new CsrfProtector(new InMemoryCsrfTokenStore(), ttlSeconds: $ttl);
                self::fail('An invalid CSRF lifetime was accepted.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        foreach ([0, CsrfProtector::MAX_TOKENS + 1] as $maximum) {
            try {
                new CsrfProtector(new InMemoryCsrfTokenStore(), maxTokens: $maximum);
                self::fail('An invalid CSRF token limit was accepted.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }
}
