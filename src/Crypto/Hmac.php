<?php

declare(strict_types=1);

namespace GouveaTech\Security\Crypto;

use InvalidArgumentException;
use Throwable;

final class Hmac
{
    public const MIN_KEY_BYTES = 32;

    /** @var list<string> */
    private const ALLOWED_ALGORITHMS = ['sha256', 'sha384', 'sha512'];

    /** @var array<string, int> */
    private const DIGEST_BYTES = ['sha256' => 32, 'sha384' => 48, 'sha512' => 64];

    private function __construct()
    {
    }

    public static function sign(string $algorithm, string $message, string $key): string
    {
        self::validateAlgorithm($algorithm);
        self::validateKey($key);

        try {
            $digest = hash_hmac($algorithm, $message, $key, true);
        } catch (Throwable $exception) {
            throw new SecurityOperationException('HMAC signing failed.', $exception);
        }

        return Base64Url::encode($digest);
    }

    public static function verify(string $algorithm, string $message, string $signature, string $key): bool
    {
        self::validateAlgorithm($algorithm);
        self::validateKey($key);

        $expectedEncodedLength = strlen(Base64Url::encode(str_repeat("\0", self::DIGEST_BYTES[$algorithm])));
        if (strlen($signature) !== $expectedEncodedLength) {
            return false;
        }

        try {
            $providedDigest = Base64Url::decode($signature);
        } catch (InvalidArgumentException) {
            return false;
        }

        try {
            $knownDigest = hash_hmac($algorithm, $message, $key, true);
        } catch (Throwable $exception) {
            throw new SecurityOperationException('HMAC verification failed.', $exception);
        }

        return hash_equals($knownDigest, $providedDigest);
    }

    private static function validateAlgorithm(string $algorithm): void
    {
        if (!in_array($algorithm, self::ALLOWED_ALGORITHMS, true)
            || !in_array($algorithm, hash_hmac_algos(), true)
        ) {
            throw new InvalidArgumentException('The HMAC algorithm is not supported.');
        }
    }

    private static function validateKey(string $key): void
    {
        if (strlen($key) < self::MIN_KEY_BYTES) {
            throw new InvalidArgumentException(sprintf(
                'HMAC keys must contain at least %d bytes.',
                self::MIN_KEY_BYTES,
            ));
        }
    }
}
