<?php

declare(strict_types=1);

namespace GouveaTech\Security\Csrf;

interface CsrfTokenStoreInterface
{
    /**
     * Return stored tokens mapped to their Unix expiration time.
     *
     * @return array<string, int>
     */
    public function all(): array;

    /**
     * Atomically prune expired tokens and add the new token while respecting the limit.
     *
     * Implementations must preserve unexpired entries until the limit is reached, then
     * evict the earliest-expiring entries first. Shared stores must serialize this update.
     */
    public function add(string $token, int $expiresAt, int $now, int $maximum): void;

    /** Remove every token owned by this store. */
    public function clear(): void;
}
