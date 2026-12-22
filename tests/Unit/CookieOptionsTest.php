<?php

declare(strict_types=1);

namespace GouveaTech\Security\Tests\Unit;

use GouveaTech\Security\Http\CookieOptions;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

final class CookieOptionsTest extends TestCase
{
    public function testSecureDefaultsAndExplicitOptionsMatchPhpSetcookieShape(): void
    {
        self::assertSame([
            'expires' => 0,
            'path' => '/',
            'domain' => null,
            'secure' => true,
            'httponly' => true,
            'samesite' => 'Lax',
        ], (new CookieOptions())->toArray());

        self::assertSame([
            'expires' => 1900000000,
            'path' => '/account',
            'domain' => 'example.com',
            'secure' => true,
            'httponly' => false,
            'samesite' => 'Strict',
        ], (new CookieOptions(
            expires: 1900000000,
            path: '/account',
            domain: 'example.com',
            httpOnly: false,
            sameSite: 'strict',
        ))->toArray());
    }

    public function testSameSiteNoneRequiresSecure(): void
    {
        try {
            new CookieOptions(secure: false, sameSite: 'None');
            self::fail('SameSite=None was accepted without Secure.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('SameSite=None cookies require Secure=true.', $exception->getMessage());
        }

        self::assertSame('None', (new CookieOptions(sameSite: 'None'))->toArray()['samesite']);
    }

    public function testInvalidExpirationPathDomainAndSameSiteAreRejected(): void
    {
        $factories = [
            static fn (): CookieOptions => new CookieOptions(expires: -1),
            static fn (): CookieOptions => new CookieOptions(path: '/ok;\r\nSet-Cookie:bad'),
            static fn (): CookieOptions => new CookieOptions(domain: 'example.com\r\n'),
            static fn (): CookieOptions => new CookieOptions(domain: 'bad_domain.example'),
            static fn (): CookieOptions => new CookieOptions(sameSite: 'None; Secure'),
        ];

        foreach ($factories as $factory) {
            try {
                $factory();
                self::fail('An invalid cookie option was accepted.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }
}
