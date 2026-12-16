<?php

declare(strict_types=1);

namespace GouveaTech\Security\Http;

use InvalidArgumentException;

final class SecurityHeaders
{
    /** @param array<string, string> $headers */
    private function __construct(private readonly array $headers)
    {
    }

    public static function recommended(): self
    {
        return new self([
            'X-Content-Type-Options' => 'nosniff',
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
            'Permissions-Policy' => 'camera=(), geolocation=(), microphone=()',
        ]);
    }

    /** A restrictive same-origin starter policy; applications must test and adapt it. */
    public static function strictSameOrigin(): self
    {
        return self::recommended()->withContentSecurityPolicy(
            "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'",
        );
    }

    public function withHeader(string $name, string $value): self
    {
        if (preg_match('/\A[A-Za-z0-9-]{1,128}\z/D', $name) !== 1
            || strlen($value) > 8192
            || preg_match('/[\x00-\x1F\x7F]/', $value) === 1
        ) {
            throw new InvalidArgumentException('The HTTP header name or value is invalid.');
        }

        $headers = $this->headers;
        foreach (array_keys($headers) as $existingName) {
            if (strcasecmp($existingName, $name) === 0) {
                unset($headers[$existingName]);
            }
        }

        $headers[$name] = $value;

        return new self($headers);
    }

    public function withContentSecurityPolicy(string $policy): self
    {
        return $this->withHeader('Content-Security-Policy', $policy);
    }

    public function withStrictTransportSecurity(int $maxAgeSeconds, bool $includeSubDomains = false): self
    {
        if ($maxAgeSeconds < 1 || $maxAgeSeconds > 63072000) {
            throw new InvalidArgumentException('HSTS max-age must be between 1 and 63072000 seconds.');
        }

        $value = 'max-age=' . $maxAgeSeconds;
        if ($includeSubDomains) {
            $value .= '; includeSubDomains';
        }

        return $this->withHeader('Strict-Transport-Security', $value);
    }

    /** @return array<string, string> */
    public function toArray(): array
    {
        return $this->headers;
    }
}
