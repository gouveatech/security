<?php

declare(strict_types=1);

namespace GouveaTech\Security\Crypto;

use InvalidArgumentException;

final class Base64Url
{
    public const MAX_BYTES = 1_048_576;

    private function __construct()
    {
    }

    public static function encode(string $bytes): string
    {
        if (strlen($bytes) > self::MAX_BYTES) {
            throw new InvalidArgumentException('The value exceeds the Base64URL size limit.');
        }

        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    public static function decode(string $encoded): string
    {
        $maximumEncodedLength = intdiv(self::MAX_BYTES * 4 + 2, 3);
        if (strlen($encoded) > $maximumEncodedLength
            || preg_match('/\A[A-Za-z0-9_-]*\z/D', $encoded) !== 1
            || strlen($encoded) % 4 === 1
        ) {
            throw new InvalidArgumentException('The value is not valid unpadded Base64URL.');
        }

        $paddingLength = (4 - strlen($encoded) % 4) % 4;
        $decoded = base64_decode(
            strtr($encoded, '-_', '+/') . str_repeat('=', $paddingLength),
            true,
        );

        if (!is_string($decoded) || self::encode($decoded) !== $encoded) {
            throw new InvalidArgumentException('The value is not valid unpadded Base64URL.');
        }

        return $decoded;
    }
}
