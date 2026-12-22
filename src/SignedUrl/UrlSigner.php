<?php

declare(strict_types=1);

namespace GouveaTech\Security\SignedUrl;

use GouveaTech\Security\Clock\ClockInterface;
use GouveaTech\Security\Clock\SystemClock;
use GouveaTech\Security\Crypto\Hmac;
use GouveaTech\Security\Http\Origin;
use InvalidArgumentException;
use Psr\Http\Message\RequestInterface;

/**
 * HMAC-SHA256 signed URLs with expiry, key identifier, purpose, optional tenant, HTTP method and optional host.
 *
 * The signature covers the method, the path, every query parameter (sorted), the purpose, the tenant, the
 * expiry, the key identifier and, when bound, the scheme and host. Purpose and tenant are not written into the
 * URL; a URL checked for another purpose or tenant fails as InvalidSignature.
 *
 * URLs must be canonical so that one URL has exactly one reading: printable ASCII, no fragment, no backslash,
 * no dot segments, upper-case percent-encoding only where needed (an encoded unreserved character, "%", "%2F" or
 * "%5C" in the path, or a control character is refused), no "+" in the query, no empty or value-less query
 * parameters, and no parameter that PHP would file under the same name as another one. Encoded percent is refused
 * to prevent a later URL decoder from reinterpreting a second encoding layer.
 *
 * A signed URL can be used any number of times until it expires. Single use needs a shared store with atomic
 * consumption, which this class does not provide.
 */
final class UrlSigner
{
    public const MAX_URL_LENGTH = 8192;
    public const MAX_TTL_SECONDS = 2_678_400;

    private const PARAM_EXPIRES = 'gt_exp';
    private const PARAM_KEY = 'gt_kid';
    private const PARAM_HOST = 'gt_h';
    private const PARAM_SIGNATURE = 'gt_sig';
    private const RESERVED_PREFIX = 'gt_';
    private const UNRESERVED = '/\A[A-Za-z0-9._~-]\z/D';

    private readonly ClockInterface $clock;

    public function __construct(private readonly SigningKeyring $keys, ?ClockInterface $clock = null)
    {
        $this->clock = $clock ?? new SystemClock();
    }

    /**
     * @param string $url absolute ("https://host/path?query") or origin-relative ("/path?query") URL; parameters
     *        whose names start with "gt_" are reserved
     * @param string $purpose what the URL grants, for example "invoice.download" ([a-z0-9._:-]{1,64})
     * @param string|null $tenant tenant the URL belongs to ([A-Za-z0-9._:-]{1,255}), or null; with gouveatech/multitenant use
     *        TenantId::canonicalValue()
     * @param bool $bindHost also sign the scheme and host; needs an absolute URL
     */
    public function sign(
        string $url,
        string $purpose,
        int $ttlSeconds,
        string $method = 'GET',
        ?string $tenant = null,
        bool $bindHost = false,
    ): string {
        self::assertScope($purpose, $method, $tenant);
        if ($ttlSeconds < 1 || $ttlSeconds > self::MAX_TTL_SECONDS) {
            throw new InvalidArgumentException('The signed URL lifetime must be between 1 second and 31 days.');
        }
        $parsed = self::parse($url);
        if ($parsed === null) {
            throw new InvalidArgumentException('The URL is not canonical and cannot be signed.');
        }
        [$origin, $path, $pairs] = $parsed;
        foreach ($pairs as [$name]) {
            if (str_starts_with($name, self::RESERVED_PREFIX)) {
                throw new InvalidArgumentException('Query parameters starting with "gt_" are reserved for signed URLs.');
            }
        }
        if ($bindHost && $origin === null) {
            throw new InvalidArgumentException('Binding the host needs an absolute URL.');
        }

        $key = $this->keys->active();
        $expires = $this->clock->now() + $ttlSeconds;
        $message = self::message($method, $bindHost ? $origin : null, $path, $pairs, $purpose, $tenant, $expires, $key->id, $bindHost);
        $suffix = self::PARAM_EXPIRES . '=' . $expires . '&' . self::PARAM_KEY . '=' . $key->id
            . ($bindHost ? '&' . self::PARAM_HOST . '=1' : '')
            . '&' . self::PARAM_SIGNATURE . '=' . Hmac::sign('sha256', $message, $key->secret());

        return $url . (str_contains($url, '?') ? '&' : '?') . $suffix;
    }

    public function verify(string $url, string $purpose, string $method = 'GET', ?string $tenant = null): VerificationStatus
    {
        self::assertScope($purpose, $method, $tenant);
        $parsed = self::parse($url);
        if ($parsed === null) {
            return VerificationStatus::Malformed;
        }
        [$origin, $path, $pairs] = $parsed;

        $reserved = [];
        $signed = [];
        foreach ($pairs as $pair) {
            if (!str_starts_with($pair[0], self::RESERVED_PREFIX)) {
                $signed[] = $pair;
                continue;
            }
            if (!in_array($pair[0], [self::PARAM_EXPIRES, self::PARAM_KEY, self::PARAM_HOST, self::PARAM_SIGNATURE], true)) {
                return VerificationStatus::Malformed;
            }
            $reserved[$pair[0]] = $pair[1];
        }
        $expires = $reserved[self::PARAM_EXPIRES] ?? '';
        $keyId = $reserved[self::PARAM_KEY] ?? '';
        $signature = $reserved[self::PARAM_SIGNATURE] ?? '';
        $host = $reserved[self::PARAM_HOST] ?? null;
        if (preg_match('/\A[1-9][0-9]{0,11}\z/D', $expires) !== 1
            || preg_match('/\A[A-Za-z0-9._-]{1,64}\z/D', $keyId) !== 1
            || preg_match('/\A[A-Za-z0-9_-]{43}\z/D', $signature) !== 1
            || ($host !== null && ($host !== '1' || $origin === null))
        ) {
            return VerificationStatus::Malformed;
        }

        $key = $this->keys->find($keyId);
        if ($key === null) {
            return VerificationStatus::UnknownKey;
        }
        $bound = $host !== null;
        $message = self::message($method, $bound ? $origin : null, $path, $signed, $purpose, $tenant, (int) $expires, $keyId, $bound);
        if (!Hmac::verify('sha256', $message, $signature, $key->secret())) {
            return VerificationStatus::InvalidSignature;
        }

        return $this->clock->now() >= (int) $expires ? VerificationStatus::Expired : VerificationStatus::Valid;
    }

    /**
     * Verify the URI and method of a PSR-7 request. Behind a proxy that rewrites the scheme or host, verify
     * host-bound URLs against the public URL instead.
     */
    public function verifyRequest(RequestInterface $request, string $purpose, ?string $tenant = null): VerificationStatus
    {
        return $this->verify((string) $request->getUri(), $purpose, strtoupper($request->getMethod()), $tenant);
    }

    private static function assertScope(string $purpose, string $method, ?string $tenant): void
    {
        if (preg_match('/\A[a-z0-9._:-]{1,64}\z/D', $purpose) !== 1) {
            throw new InvalidArgumentException('The signed URL purpose must match [a-z0-9._:-]{1,64}.');
        }
        if (preg_match('/\A[A-Z]{1,16}\z/D', $method) !== 1) {
            throw new InvalidArgumentException('The signed URL method must be an upper-case HTTP method.');
        }
        if ($tenant !== null && preg_match('/\A[A-Za-z0-9._:-]{1,255}\z/D', $tenant) !== 1) {
            throw new InvalidArgumentException('The signed URL tenant must match [A-Za-z0-9._:-]{1,255}.');
        }
    }

    /** @param list<array{string, string, string}> $pairs */
    private static function message(
        string $method,
        ?string $origin,
        string $path,
        array $pairs,
        string $purpose,
        ?string $tenant,
        int $expires,
        string $keyId,
        bool $bound,
    ): string {
        usort($pairs, static fn (array $a, array $b): int => strcmp($a[2], $b[2]));
        $query = implode('&', array_map(static fn (array $pair): string => $pair[2], $pairs));

        // Every field is validated printable ASCII without line breaks, so the line-separated layout is unambiguous.
        return implode("\n", [
            'GT-SIGNED-URL-v1',
            $method,
            $origin ?? '',
            $path,
            $query,
            $purpose,
            $tenant ?? '',
            (string) $expires,
            $keyId,
            $bound ? '1' : '0',
        ]);
    }

    /**
     * Split a canonical URL into origin (or null), raw path and query pairs [decoded name, decoded value, raw pair].
     *
     * @return array{?string, string, list<array{string, string, string}>}|null null when the URL is not canonical
     */
    private static function parse(string $url): ?array
    {
        if ($url === '' || strlen($url) > self::MAX_URL_LENGTH || preg_match('/\A[\x21-\x7E]+\z/D', $url) !== 1
            || str_contains($url, '#') || str_contains($url, '\\')
        ) {
            return null;
        }

        $origin = null;
        $rest = $url;
        if (!str_starts_with($url, '/')) {
            if (preg_match('~\A(https?://[^/?]+)(/.*)\z~sD', $url, $match) !== 1 || !Origin::isCanonical($match[1])) {
                return null;
            }
            $origin = $match[1];
            $rest = $match[2];
        } elseif (str_starts_with($url, '//')) {
            return null;
        }

        $parts = explode('?', $rest, 2);
        $path = $parts[0];
        if (!self::validPath($path)) {
            return null;
        }
        if (!isset($parts[1])) {
            return [$origin, $path, []];
        }

        $pairs = [];
        $phpNames = [];
        foreach (explode('&', $parts[1]) as $raw) {
            $pieces = explode('=', $raw, 2);
            if (count($pieces) !== 2 || $pieces[0] === '' || !self::validQueryPart($pieces[0]) || !self::validQueryPart($pieces[1])) {
                return null;
            }
            $name = rawurldecode($pieces[0]);
            // PHP files "a.b", "a b" and "a[x]" under other names; refuse names it would rewrite or turn into arrays.
            if (preg_match('/[\x00-\x20.\[\]\x7F]/', $name) === 1 || isset($phpNames[$name])) {
                return null;
            }
            $phpNames[$name] = true;
            $pairs[] = [$name, rawurldecode($pieces[1]), $raw];
        }

        return [$origin, $path, $pairs];
    }

    private static function validPath(string $path): bool
    {
        if ($path === '' || $path[0] !== '/' || preg_match('#\A[A-Za-z0-9._~!$&\'()*+,;=:@/%-]*\z#D', $path) !== 1) {
            return false;
        }
        foreach (explode('/', $path) as $segment) {
            if ($segment === '.' || $segment === '..') {
                return false;
            }
        }

        return self::validEncodings($path, ['%2F', '%5C']);
    }

    private static function validQueryPart(string $part): bool
    {
        return preg_match('#\A[A-Za-z0-9._~!$\'()*,;:@/?%-]*\z#D', $part) === 1 && self::validEncodings($part, []);
    }

    /** @param list<string> $forbidden */
    private static function validEncodings(string $text, array $forbidden): bool
    {
        $offset = 0;
        while (($position = strpos($text, '%', $offset)) !== false) {
            $code = substr($text, $position + 1, 2);
            if (preg_match('/\A[0-9A-F]{2}\z/D', $code) !== 1) {
                return false;
            }
            $byte = chr((int) hexdec($code));
            if (preg_match(self::UNRESERVED, $byte) === 1 || $byte === '%' || ord($byte) < 0x20 || ord($byte) === 0x7F || in_array('%' . $code, $forbidden, true)) {
                return false;
            }
            $offset = $position + 3;
        }

        return true;
    }
}
