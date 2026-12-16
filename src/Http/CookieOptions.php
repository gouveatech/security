<?php

declare(strict_types=1);

namespace GouveaTech\Security\Http;

use InvalidArgumentException;

final class CookieOptions
{
    private readonly string $normalizedSameSite;

    public function __construct(
        public readonly int $expires = 0,
        public readonly string $path = '/',
        public readonly ?string $domain = null,
        public readonly bool $secure = true,
        public readonly bool $httpOnly = true,
        string $sameSite = 'Lax',
    ) {
        if ($expires < 0) {
            throw new InvalidArgumentException('Cookie expiration cannot be negative.');
        }

        if (strlen($path) > 1024 || preg_match('#\A/[A-Za-z0-9/._%~-]*\z#D', $path) !== 1) {
            throw new InvalidArgumentException('Cookie path is invalid.');
        }

        if ($domain !== null) {
            self::validateDomain($domain);
        }

        $normalizedSameSite = match (strtolower($sameSite)) {
            'lax' => 'Lax',
            'strict' => 'Strict',
            'none' => 'None',
            default => throw new InvalidArgumentException('SameSite must be Lax, Strict, or None.'),
        };

        if ($normalizedSameSite === 'None' && !$secure) {
            throw new InvalidArgumentException('SameSite=None cookies require Secure=true.');
        }

        $this->normalizedSameSite = $normalizedSameSite;
    }

    /** @return array{expires: int, path: string, domain: ?string, secure: bool, httponly: bool, samesite: string} */
    public function toArray(): array
    {
        return [
            'expires' => $this->expires,
            'path' => $this->path,
            'domain' => $this->domain,
            'secure' => $this->secure,
            'httponly' => $this->httpOnly,
            'samesite' => $this->normalizedSameSite,
        ];
    }

    private static function validateDomain(string $domain): void
    {
        $hostname = str_starts_with($domain, '.') ? substr($domain, 1) : $domain;
        if ($hostname === '' || strlen($hostname) > 253) {
            throw new InvalidArgumentException('Cookie domain is invalid.');
        }

        foreach (explode('.', $hostname) as $label) {
            if (strlen($label) > 63
                || preg_match('/\A[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\z/D', $label) !== 1
            ) {
                throw new InvalidArgumentException('Cookie domain is invalid.');
            }
        }
    }
}
