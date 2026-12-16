<?php

declare(strict_types=1);

namespace GouveaTech\Security\Csrf;

use GouveaTech\Security\Crypto\Base64Url;
use InvalidArgumentException;
use LogicException;

final class NativeSessionCsrfTokenStore implements CsrfTokenStoreInterface
{
    public const DEFAULT_SESSION_KEY = '_gouveatech_security_csrf_tokens';

    private readonly string $sessionKey;

    public function __construct(string $sessionKey = self::DEFAULT_SESSION_KEY)
    {
        if (preg_match('/\A[A-Za-z0-9_.:-]{1,128}\z/D', $sessionKey) !== 1) {
            throw new InvalidArgumentException('The CSRF session key is invalid.');
        }

        $this->sessionKey = $sessionKey;
    }

    public function all(): array
    {
        $this->assertSessionActive();

        $session = $_SESSION ?? null;
        if (!is_array($session)) {
            return [];
        }

        $stored = $session[$this->sessionKey] ?? null;
        if (!is_array($stored)) {
            return [];
        }

        $tokens = [];
        foreach ($stored as $token => $expiresAt) {
            if (!is_string($token)
                || !self::isValidToken($token)
                || !is_int($expiresAt)
            ) {
                continue;
            }

            $tokens[$token] = $expiresAt;
        }

        return $tokens;
    }

    public function add(string $token, int $expiresAt, int $now, int $maximum): void
    {
        $this->assertSessionActive();

        if (!self::isValidToken($token)
            || $expiresAt <= $now
            || $maximum < 1
            || $maximum > CsrfProtector::MAX_TOKENS
        ) {
            throw new InvalidArgumentException('The CSRF token storage request is invalid.');
        }

        $tokens = $this->all();
        foreach ($tokens as $existingToken => $existingExpiry) {
            if ($existingExpiry <= $now) {
                unset($tokens[$existingToken]);
            }
        }

        asort($tokens, SORT_NUMERIC);
        while (count($tokens) >= $maximum) {
            $oldestToken = array_key_first($tokens);
            unset($tokens[$oldestToken]);
        }

        $tokens[$token] = $expiresAt;
        $_SESSION[$this->sessionKey] = $tokens;
    }

    public function clear(): void
    {
        $this->assertSessionActive();
        unset($_SESSION[$this->sessionKey]);
    }

    private function assertSessionActive(): void
    {
        if (!function_exists('session_status')
            || !defined('PHP_SESSION_ACTIVE')
            || session_status() !== PHP_SESSION_ACTIVE
        ) {
            throw new LogicException('An active PHP session is required for the session CSRF store.');
        }
    }

    private static function isValidToken(string $token): bool
    {
        if (strlen($token) !== 43) {
            return false;
        }

        try {
            return strlen(Base64Url::decode($token)) === 32;
        } catch (InvalidArgumentException) {
            return false;
        }
    }
}
