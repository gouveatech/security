<?php

declare(strict_types=1);

namespace GouveaTech\Security\Csrf;

use GouveaTech\Security\Token\TokenGenerator;
use GouveaTech\Security\Crypto\Base64Url;
use InvalidArgumentException;

final class CsrfProtector
{
    public const DEFAULT_TTL_SECONDS = 7200;

    public const MAX_TTL_SECONDS = 86400;

    public const DEFAULT_MAX_TOKENS = 64;

    public const MAX_TOKENS = 1024;

    private readonly TokenGenerator $tokenGenerator;

    public function __construct(
        private readonly CsrfTokenStoreInterface $store,
        private readonly int $ttlSeconds = self::DEFAULT_TTL_SECONDS,
        private readonly int $maxTokens = self::DEFAULT_MAX_TOKENS,
        ?TokenGenerator $tokenGenerator = null,
    ) {
        if ($ttlSeconds < 1 || $ttlSeconds > self::MAX_TTL_SECONDS) {
            throw new InvalidArgumentException(sprintf(
                'CSRF token lifetime must be between 1 and %d seconds.',
                self::MAX_TTL_SECONDS,
            ));
        }

        if ($maxTokens < 1 || $maxTokens > self::MAX_TOKENS) {
            throw new InvalidArgumentException(sprintf(
                'The CSRF token limit must be between 1 and %d.',
                self::MAX_TOKENS,
            ));
        }

        $this->tokenGenerator = $tokenGenerator ?? new TokenGenerator();
    }

    /** Add a token without invalidating unexpired tokens already used by open forms. */
    public function issueToken(): string
    {
        $now = time();
        $token = $this->tokenGenerator->urlSafe();
        $this->store->add($token, $now + $this->ttlSeconds, $now, $this->maxTokens);

        return $token;
    }

    /** Issue a fresh token while keeping older, unexpired form tokens valid. */
    public function rotate(): string
    {
        return $this->issueToken();
    }

    /** Validate untrusted request input without consuming the token. */
    public function verify(mixed $candidate): bool
    {
        if (!is_string($candidate) || !self::isValidToken($candidate)) {
            return false;
        }

        $now = time();
        $matched = false;
        foreach ($this->store->all() as $token => $expiresAt) {
            if ($expiresAt <= $now
                || !self::isValidToken($token)
            ) {
                continue;
            }

            $same = hash_equals($token, $candidate);
            $matched = $same || $matched;
        }

        return $matched;
    }

    public function invalidate(): void
    {
        $this->store->clear();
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
