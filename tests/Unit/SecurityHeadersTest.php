<?php

declare(strict_types=1);

namespace GouveaTech\Security\Tests\Unit;

use GouveaTech\Security\Http\SecurityHeaders;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

final class SecurityHeadersTest extends TestCase
{
    public function testRecommendedProfileOmitsApplicationSpecificCspAndHsts(): void
    {
        $headers = SecurityHeaders::recommended()->toArray();

        self::assertSame('nosniff', $headers['X-Content-Type-Options']);
        self::assertSame('strict-origin-when-cross-origin', $headers['Referrer-Policy']);
        self::assertArrayHasKey('Permissions-Policy', $headers);
        self::assertArrayNotHasKey('Content-Security-Policy', $headers);
        self::assertArrayNotHasKey('Strict-Transport-Security', $headers);
    }

    public function testStrictProfileAndExplicitHstsAreConfigurable(): void
    {
        $headers = SecurityHeaders::strictSameOrigin()
            ->withStrictTransportSecurity(31536000, includeSubDomains: true)
            ->toArray();

        self::assertStringContainsString("default-src 'self'", $headers['Content-Security-Policy']);
        self::assertSame('max-age=31536000; includeSubDomains', $headers['Strict-Transport-Security']);
    }

    public function testCustomHeaderOverridesNameCaseInsensitively(): void
    {
        $headers = SecurityHeaders::recommended()
            ->withHeader('referrer-policy', 'no-referrer')
            ->toArray();

        self::assertCount(3, $headers);
        self::assertSame('no-referrer', $headers['referrer-policy']);
    }

    public function testMalformedNamesValuesAndHstsAgesAreRejected(): void
    {
        foreach ([
            ['Bad Header', 'x'],
            ["X-Test\r\nInjected", 'x'],
            ['X-Test', "safe\r\nSet-Cookie: injected=1"],
            ['X-Test', "nul\x00value"],
        ] as [$name, $value]) {
            try {
                SecurityHeaders::recommended()->withHeader($name, $value);
                self::fail('A malformed HTTP header was accepted.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        foreach ([0, 63072001] as $age) {
            try {
                SecurityHeaders::recommended()->withStrictTransportSecurity($age);
                self::fail('An out-of-range HSTS age was accepted.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }
}
