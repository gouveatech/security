<?php

declare(strict_types=1);

namespace GouveaTech\Security\SignedUrl;

use InvalidArgumentException;

/**
 * Keys of signed URLs: the active key signs, every key verifies. To rotate, add a new active key and keep the
 * previous one until the URLs it signed have expired, then remove it.
 */
final class SigningKeyring
{
    /** @var array<string, SigningKey> */
    private readonly array $keys;

    public function __construct(private readonly SigningKey $active, SigningKey ...$previous)
    {
        $keys = [$active->id => $active];
        foreach ($previous as $key) {
            if (isset($keys[$key->id])) {
                throw new InvalidArgumentException('Signing key identifiers must be unique in a keyring.');
            }
            $keys[$key->id] = $key;
        }
        $this->keys = $keys;
    }

    public function active(): SigningKey
    {
        return $this->active;
    }

    public function find(string $id): ?SigningKey
    {
        return $this->keys[$id] ?? null;
    }
}
