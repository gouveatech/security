<?php

declare(strict_types=1);

namespace GouveaTech\Security\Tests\Unit;

use GouveaTech\Security\Csrf\CsrfProtector;
use GouveaTech\Security\Csrf\NativeSessionCsrfTokenStore;
use LogicException;
use PHPUnit\Framework\TestCase;

final class NativeSessionCsrfTokenStoreTest extends TestCase
{
    public function testStoreDoesNotStartASessionImplicitly(): void
    {
        $store = new NativeSessionCsrfTokenStore();

        if (!function_exists('session_status')) {
            try {
                $store->all();
                self::fail('The session adapter should fail when the session extension is unavailable.');
            } catch (LogicException) {
                $this->addToAssertionCount(1);
            }

            return;
        }

        if (session_status() === PHP_SESSION_ACTIVE) {
            self::assertSame(PHP_SESSION_ACTIVE, session_status());

            return;
        }

        try {
            $store->all();
            self::fail('The session adapter should require an explicitly active session.');
        } catch (LogicException $exception) {
            self::assertSame(
                'An active PHP session is required for the session CSRF store.',
                $exception->getMessage(),
            );
        }

        self::assertNotSame(PHP_SESSION_ACTIVE, session_status());
    }

    public function testMultipleFormTokensSurviveRotationInTheNativeSession(): void
    {
        if (!function_exists('session_start')) {
            $this->expectException(LogicException::class);
            (new NativeSessionCsrfTokenStore())->all();

            return;
        }

        $startedHere = session_status() !== PHP_SESSION_ACTIVE;
        $originalSavePath = session_save_path();
        $originalSavePath = $originalSavePath === false ? null : $originalSavePath;
        if ($startedHere) {
            session_save_path(sys_get_temp_dir());
            if (!session_start(['use_cookies' => 0])) {
                session_save_path($originalSavePath);
                self::fail('The test session could not be started.');
            }
        }

        $key = 'gouveatech_security_test_' . bin2hex(random_bytes(8));
        $store = new NativeSessionCsrfTokenStore($key);
        $protector = new CsrfProtector($store);

        try {
            $first = $protector->issueToken();
            $second = $protector->issueToken();
            $rotated = $protector->rotate();

            self::assertTrue($protector->verify($first));
            self::assertTrue($protector->verify($second));
            self::assertTrue($protector->verify($rotated));

            $protector->invalidate();
            self::assertFalse($protector->verify($first));
            self::assertSame([], $store->all());
        } finally {
            unset($_SESSION[$key]);
            if ($startedHere) {
                // This test started the session (a failed start ended the test above), so it closes it.
                session_destroy();
                session_id('');
                session_save_path($originalSavePath);
            }
        }
    }
}
