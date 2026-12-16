<?php

declare(strict_types=1);

namespace GouveaTech\Security\Token;

use GouveaTech\Security\Crypto\Base64Url;
use GouveaTech\Security\Crypto\SecurityOperationException;
use InvalidArgumentException;
use Throwable;

final class TokenGenerator
{
    public const MIN_BYTES = 16;

    public const MAX_BYTES = 1024;

    public const DEFAULT_TOKEN_BYTES = 32;

    public const DEFAULT_OPAQUE_ID_BYTES = 16;

    public function hex(int $bytes = self::DEFAULT_TOKEN_BYTES): string
    {
        return bin2hex($this->randomBytes($bytes));
    }

    public function urlSafe(int $bytes = self::DEFAULT_TOKEN_BYTES): string
    {
        return Base64Url::encode($this->randomBytes($bytes));
    }

    public function opaqueId(int $bytes = self::DEFAULT_OPAQUE_ID_BYTES): string
    {
        return $this->urlSafe($bytes);
    }

    /**
     * Compare a known token with untrusted input using PHP's timing-safe primitive.
     */
    public static function matches(string $knownToken, mixed $candidate): bool
    {
        return is_string($candidate) && hash_equals($knownToken, $candidate);
    }

    private function randomBytes(int $bytes): string
    {
        if ($bytes < self::MIN_BYTES || $bytes > self::MAX_BYTES) {
            throw new InvalidArgumentException(sprintf(
                'Token length must be between %d and %d bytes.',
                self::MIN_BYTES,
                self::MAX_BYTES,
            ));
        }

        try {
            return random_bytes($bytes);
        } catch (Throwable $exception) {
            throw new SecurityOperationException('Secure token generation failed.', $exception);
        }
    }
}
