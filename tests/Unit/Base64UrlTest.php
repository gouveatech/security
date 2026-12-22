<?php

declare(strict_types=1);

namespace GouveaTech\Security\Tests\Unit;

use GouveaTech\Security\Crypto\Base64Url;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

final class Base64UrlTest extends TestCase
{
    public function testBinaryValuesRoundTripWithoutPadding(): void
    {
        $binary = "\x00\xFF\x10payload\x80";
        $encoded = Base64Url::encode($binary);

        self::assertDoesNotMatchRegularExpression('/[=+\/]/', $encoded);
        self::assertSame($binary, Base64Url::decode($encoded));
    }

    public function testEmptyValueHasCanonicalEmptyEncoding(): void
    {
        self::assertSame('', Base64Url::encode(''));
        self::assertSame('', Base64Url::decode(''));
    }

    public function testMalformedAndNonCanonicalInputsAreRejected(): void
    {
        foreach (['a', 'abc=', 'ab+c', 'ab/c', 'a b', "a\n", str_repeat('A', 42) . 'B'] as $invalid) {
            try {
                Base64Url::decode($invalid);
                self::fail('Malformed Base64URL was accepted.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testValuesLargerThanTheDocumentedLimitAreRejected(): void
    {
        $oversized = str_repeat('x', Base64Url::MAX_BYTES + 1);

        try {
            Base64Url::encode($oversized);
            self::fail('An oversized value was encoded.');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
    }
}
