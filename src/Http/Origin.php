<?php

declare(strict_types=1);

namespace GouveaTech\Security\Http;

/** Strict syntax of the Origin header and of configured origins. */
final class Origin
{
    private function __construct()
    {
    }

    /**
     * Whether $origin is a serialized origin as browsers send it: "scheme://host[:port]" with scheme http or
     * https, a lower-case host, and no path, credentials, trailing dot or default port.
     */
    public static function isCanonical(string $origin): bool
    {
        if (preg_match('~\A(https?)://([a-z0-9.-]{1,253}|\[[0-9a-f:.]{2,45}\])(?::([0-9]{1,5}))?\z~D', $origin, $match) !== 1) {
            return false;
        }
        $host = $match[2];
        if ($host[0] === '[' && filter_var(substr($host, 1, -1), FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
            return false;
        }
        if ($host[0] !== '[' && (str_starts_with($host, '.') || str_ends_with($host, '.') || str_contains($host, '..'))) {
            return false;
        }
        if (!isset($match[3])) {
            return true;
        }
        $port = $match[3];
        $default = $match[1] === 'https' ? '443' : '80';

        return $port[0] !== '0' && (int) $port <= 65535 && $port !== $default;
    }
}
