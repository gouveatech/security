<?php

declare(strict_types=1);

namespace GouveaTech\Security\Http\Csrf;

use Psr\Http\Message\ServerRequestInterface;
use Throwable;

/**
 * Read-only, bounded view of a request body for CSRF checks. The stream position is restored after reading.
 *
 * @internal
 */
final class RequestBody
{
    private bool $read = false;
    private ?string $contents = null;
    private readonly string $mediaType;
    private readonly bool $ambiguousMediaType;

    public function __construct(private readonly ServerRequestInterface $request, private readonly int $limit)
    {
        $types = $request->getHeader('Content-Type');
        $type = $types[0] ?? '';
        $mediaPart = trim(explode(';', $type, 2)[0]);
        $this->ambiguousMediaType = count($types) > 1 || str_contains($mediaPart, ',');
        $this->mediaType = strtolower(trim(explode(';', $type, 2)[0]));
    }

    public function hasAmbiguousMediaType(): bool
    {
        return $this->ambiguousMediaType;
    }

    public function isUrlEncoded(): bool
    {
        return $this->mediaType === 'application/x-www-form-urlencoded';
    }

    public function isJson(): bool
    {
        return $this->mediaType === 'application/json'
            || preg_match('~\Aapplication/[a-z0-9.+-]+\+json\z~D', $this->mediaType) === 1;
    }

    /** The raw body, or null when the stream is not seekable, cannot be read, or exceeds the limit. */
    public function contents(): ?string
    {
        if ($this->read) {
            return $this->contents;
        }
        $this->read = true;
        $stream = $this->request->getBody();
        try {
            if (!$stream->isSeekable() || !$stream->isReadable()) {
                return null;
            }
            $size = $stream->getSize();
            if ($size !== null && $size > $this->limit) {
                return null;
            }
            $position = $stream->tell();
            $stream->rewind();
            $buffer = '';
            while (!$stream->eof() && strlen($buffer) <= $this->limit) {
                $chunk = $stream->read(min(65536, $this->limit + 1 - strlen($buffer)));
                if ($chunk === '') {
                    break;
                }
                $buffer .= $chunk;
            }
            $stream->seek($position);
        } catch (Throwable) {
            return null;
        }

        return $this->contents = strlen($buffer) > $this->limit ? null : $buffer;
    }

    /** How many pairs of an urlencoded string PHP would file under $field (as a value or an array entry). */
    public static function countUrlEncoded(string $encoded, string $field): int
    {
        $count = 0;
        foreach (self::pairs($encoded) as [$name]) {
            if ($name[0] === $field) {
                ++$count;
            }
        }

        return $count;
    }

    /** The value of the single occurrence of $field, Ambiguous for an array entry, or null when absent. */
    public static function urlEncodedValue(string $encoded, string $field): string|CsrfFailureReason|null
    {
        foreach (self::pairs($encoded) as [$name, $value]) {
            if ($name[0] === $field) {
                return $name[1] ? CsrfFailureReason::Ambiguous : $value;
            }
        }

        return null;
    }

    /**
     * Keys of the top-level JSON object, duplicates included, or null when the text is not an object.
     * json_decode() keeps only the last duplicate, so duplicates are found here, before decoding.
     *
     * @return list<string>|null
     */
    public static function topLevelJsonKeys(string $json): ?array
    {
        $length = strlen($json);
        $i = 0;
        while ($i < $length && str_contains(" \t\r\n", $json[$i])) {
            ++$i;
        }
        if ($i >= $length || $json[$i] !== '{') {
            return null;
        }

        $keys = [];
        $depth = 0;
        for (; $i < $length; ++$i) {
            $char = $json[$i];
            if ($char === '"') {
                $start = $i + 1;
                for (++$i; $i < $length && $json[$i] !== '"'; ++$i) {
                    if ($json[$i] === '\\') {
                        ++$i;
                    }
                }
                if ($i >= $length) {
                    return null;
                }
                if ($depth === 1) {
                    $next = $i + 1;
                    while ($next < $length && str_contains(" \t\r\n", $json[$next])) {
                        ++$next;
                    }
                    if ($next < $length && $json[$next] === ':') {
                        $key = json_decode('"' . substr($json, $start, $i - $start) . '"');
                        if (!is_string($key)) {
                            return null;
                        }
                        $keys[] = $key;
                    }
                }
                continue;
            }
            if ($char === '{' || $char === '[') {
                ++$depth;
            } elseif ($char === '}' || $char === ']') {
                --$depth;
            }
        }

        return $keys;
    }

    /**
     * Pairs of an urlencoded string, with each name as PHP's parser files it: [top-level name, is array entry].
     *
     * @return list<array{array{string, bool}, string}>
     */
    private static function pairs(string $encoded): array
    {
        $pairs = [];
        foreach (explode('&', $encoded) as $pair) {
            if ($pair === '') {
                continue;
            }
            $parts = explode('=', $pair, 2);
            $name = ltrim(urldecode($parts[0]), ' ');
            if ($name === '') {
                continue;
            }
            $array = false;
            $open = strpos($name, '[');
            if ($open !== false && $open > 0 && strpos($name, ']', $open) !== false) {
                $name = substr($name, 0, $open);
                $array = true;
            }
            $name = strtr($name, [' ' => '_', '.' => '_', '[' => '_']);
            $pairs[] = [[$name, $array], urldecode($parts[1] ?? '')];
        }

        return $pairs;
    }
}
