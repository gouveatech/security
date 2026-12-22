<?php

declare(strict_types=1);

namespace GouveaTech\Security\SignedUrl;

use GouveaTech\Security\Crypto\Hmac;
use Closure;
use InvalidArgumentException;
use LogicException;

/** HMAC key of signed URLs. The identifier travels in the URL ("gt_kid"); the secret never leaves the server. */
final class SigningKey
{
    /** @var Closure(): string */
    private readonly Closure $secretProvider;

    public function __construct(
        public readonly string $id,
        #[\SensitiveParameter] string $secret,
    ) {
        $this->secretProvider = static fn (): string => $secret;
        if (preg_match('/\A[A-Za-z0-9._-]{1,64}\z/D', $id) !== 1) {
            throw new InvalidArgumentException('Signing key identifiers must match [A-Za-z0-9._-]{1,64}.');
        }
        if (strlen($secret) < Hmac::MIN_KEY_BYTES) {
            throw new InvalidArgumentException(sprintf('Signing keys must contain at least %d bytes.', Hmac::MIN_KEY_BYTES));
        }
    }

    /** @internal */
    public function secret(): string
    {
        return ($this->secretProvider)();
    }

    /** @return array{id: string, secret: string} */
    public function __debugInfo(): array
    {
        return ['id' => $this->id, 'secret' => '[redacted]'];
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new LogicException('Signing keys cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new LogicException('Signing keys cannot be unserialized.');
    }
}
