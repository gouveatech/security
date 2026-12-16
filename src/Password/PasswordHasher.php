<?php

declare(strict_types=1);

namespace GouveaTech\Security\Password;

use GouveaTech\Security\Crypto\SecurityOperationException;
use InvalidArgumentException;
use Throwable;

final class PasswordHasher
{
    private readonly string $algorithm;

    public function __construct(?string $algorithm = null)
    {
        $algorithm ??= (string) PASSWORD_DEFAULT;
        $allowed = [(string) PASSWORD_DEFAULT];

        if (self::argon2idAvailable()) {
            $allowed[] = 'argon2id';
        }

        if (!in_array($algorithm, $allowed, true)
            || !in_array($algorithm, password_algos(), true)
        ) {
            throw new InvalidArgumentException('The requested password algorithm is not supported by this runtime.');
        }

        $this->algorithm = $algorithm;
    }

    public static function argon2idAvailable(): bool
    {
        return defined('PASSWORD_ARGON2ID')
            && in_array((string) constant('PASSWORD_ARGON2ID'), password_algos(), true);
    }

    public function hash(string $password): string
    {
        try {
            return password_hash($password, $this->algorithm);
        } catch (Throwable $exception) {
            throw new SecurityOperationException('Password hashing failed.', $exception);
        }
    }

    public function verify(string $password, string $hash): bool
    {
        try {
            return password_verify($password, $hash);
        } catch (Throwable $exception) {
            throw new SecurityOperationException('Password verification failed.', $exception);
        }
    }

    public function needsRehash(string $hash): bool
    {
        try {
            return password_needs_rehash($hash, $this->algorithm);
        } catch (Throwable $exception) {
            throw new SecurityOperationException('Password rehash check failed.', $exception);
        }
    }
}
