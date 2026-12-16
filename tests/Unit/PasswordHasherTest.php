<?php

declare(strict_types=1);

namespace GouveaTech\Security\Tests\Unit;

use GouveaTech\Security\Crypto\SecurityOperationException;
use GouveaTech\Security\Password\PasswordHasher;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

final class PasswordHasherTest extends TestCase
{
    public function testDefaultHashVerifiesWithoutReturningThePassword(): void
    {
        $password = 'synthetic-password-for-tests';
        $hasher = new PasswordHasher();
        $hash = $hasher->hash($password);

        self::assertNotSame($password, $hash);
        self::assertTrue($hasher->verify($password, $hash));
        self::assertFalse($hasher->verify('incorrect-synthetic-password', $hash));
        self::assertFalse($hasher->needsRehash($hash));
    }

    public function testCurrentHasherRequestsRehashForLegacyCost(): void
    {
        $legacyHash = password_hash('synthetic-password', PASSWORD_BCRYPT, ['cost' => 4]);
        self::assertIsString($legacyHash);

        self::assertTrue((new PasswordHasher())->needsRehash($legacyHash));
    }

    public function testArgon2idIsUsedOnlyWhenAvailable(): void
    {
        if (PasswordHasher::argon2idAvailable()) {
            $hasher = new PasswordHasher('argon2id');
            $hash = $hasher->hash('synthetic-argon-password');
            self::assertTrue($hasher->verify('synthetic-argon-password', $hash));

            return;
        }

        try {
            new PasswordHasher('argon2id');
            self::fail('Unavailable Argon2id was accepted.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame(
                'The requested password algorithm is not supported by this runtime.',
                $exception->getMessage(),
            );
        }
    }

    public function testUnsupportedAlgorithmFailsWithoutIncludingPasswordInput(): void
    {
        $password = 'never-include-this-in-errors';

        try {
            new PasswordHasher('md5');
            self::fail('A non-password algorithm was accepted.');
        } catch (InvalidArgumentException $exception) {
            self::assertStringNotContainsString($password, $exception->getMessage());
            self::assertSame(
                'The requested password algorithm is not supported by this runtime.',
                $exception->getMessage(),
            );
        }
    }

    public function testMalformedStoredHashVerifiesAsFalse(): void
    {
        self::assertFalse((new PasswordHasher())->verify('synthetic-password', 'not-a-password-hash'));
    }

    public function testOperationExceptionMessagesAreGeneric(): void
    {
        $exception = new SecurityOperationException('Password hashing failed.');

        self::assertSame('Password hashing failed.', $exception->getMessage());
        self::assertStringNotContainsString('never-include-this-in-errors', $exception->getMessage());
    }
}
