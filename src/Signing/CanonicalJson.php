<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

use JsonException;

/**
 * Deterministic JSON for signing artifacts: object keys sorted recursively, lists kept in order,
 * unescaped slashes and unicode, zero fractions preserved.
 */
final class CanonicalJson
{
    /**
     * @param  array<mixed>  $data
     *
     * @throws JsonException
     */
    public static function encode(array $data): string
    {
        return json_encode(self::sort($data), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR);
    }

    private static function sort(mixed $value): mixed
    {
        if (! is_array($value)) {
            return $value;
        }

        if (! array_is_list($value)) {
            ksort($value, SORT_STRING);
        }

        return array_map(self::sort(...), $value);
    }
}
