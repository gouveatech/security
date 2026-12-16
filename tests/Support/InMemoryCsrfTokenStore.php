<?php

declare(strict_types=1);

namespace GouveaTech\Security\Tests\Support;

use GouveaTech\Security\Csrf\CsrfTokenStoreInterface;

final class InMemoryCsrfTokenStore implements CsrfTokenStoreInterface
{
    /** @var array<string, int> */
    private array $tokens = [];

    public function all(): array
    {
        return $this->tokens;
    }

    public function add(string $token, int $expiresAt, int $now, int $maximum): void
    {
        foreach ($this->tokens as $existingToken => $existingExpiry) {
            if ($existingExpiry <= $now) {
                unset($this->tokens[$existingToken]);
            }
        }

        asort($this->tokens, SORT_NUMERIC);
        while (count($this->tokens) >= $maximum) {
            $oldestToken = array_key_first($this->tokens);
            if ($oldestToken === null) {
                break;
            }

            unset($this->tokens[$oldestToken]);
        }

        $this->tokens[$token] = $expiresAt;
    }

    public function clear(): void
    {
        $this->tokens = [];
    }

    /** @param array<string, int> $tokens */
    public function seed(array $tokens): void
    {
        $this->tokens = $tokens;
    }
}
