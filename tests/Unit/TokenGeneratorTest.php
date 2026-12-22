<?php

declare(strict_types=1);

namespace GouveaTech\Security\Tests\Unit;

use GouveaTech\Security\Token\TokenGenerator;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

final class TokenGeneratorTest extends TestCase
{
    public function testFormatsAndLengthsAreDefined(): void
    {
        $generator = new TokenGenerator();

        $hex = $generator->hex();
        $urlSafe = $generator->urlSafe();
        $opaqueId = $generator->opaqueId();

        self::assertSame(64, strlen($hex));
        self::assertMatchesRegularExpression('/\A[a-f0-9]{64}\z/D', $hex);
        self::assertSame(43, strlen($urlSafe));
        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]{43}\z/D', $urlSafe);
        self::assertSame(22, strlen($opaqueId));
        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]{22}\z/D', $opaqueId);
    }

    public function testSupportedMinimumAndMaximumLengthsAreAccepted(): void
    {
        $generator = new TokenGenerator();

        self::assertSame(32, strlen($generator->hex(TokenGenerator::MIN_BYTES)));
        self::assertSame(2048, strlen($generator->hex(TokenGenerator::MAX_BYTES)));
    }

    public function testLengthsOutsideBoundsAreRejectedBeforeGeneration(): void
    {
        $generator = new TokenGenerator();

        foreach ([0, TokenGenerator::MIN_BYTES - 1, TokenGenerator::MAX_BYTES + 1] as $length) {
            try {
                $generator->urlSafe($length);
                self::fail('An out-of-range token length was accepted.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testSmallSampleHasNoRepeatedTokens(): void
    {
        $generator = new TokenGenerator();
        $tokens = [];

        for ($index = 0; $index < 32; $index++) {
            $tokens[] = $generator->urlSafe();
        }

        self::assertCount(count($tokens), array_unique($tokens));
    }

    public function testComparisonHandlesValidAndMalformedCandidates(): void
    {
        self::assertTrue(TokenGenerator::matches('known-token', 'known-token'));
        self::assertFalse(TokenGenerator::matches('known-token', 'different-token'));
        self::assertFalse(TokenGenerator::matches('known-token', null));
        self::assertFalse(TokenGenerator::matches('known-token', ['known-token']));
    }
}
