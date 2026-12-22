<?php

declare(strict_types=1);

namespace Siteinel\Core\Support;

/**
 * Text clean-up without the mbstring extension, which PHP does not guarantee: the WordPress gate
 * runs before WordPress can supply its own mb_* functions, and an error there lets the visitor in.
 */
final class Utf8
{
    /** Valid UTF-8 (bad bytes become U+FFFD), cut to at most $maxCharacters whole characters. */
    public static function clean(string $text, int $maxCharacters): string
    {
        // A character is at most 4 bytes: drop the rest first, so huge input stays cheap.
        $text = substr($text, 0, $maxCharacters * 4);
        $valid = json_decode((string) json_encode($text, JSON_INVALID_UTF8_SUBSTITUTE));

        return preg_match('/^.{0,'.$maxCharacters.'}/us', is_string($valid) ? $valid : '', $match) === 1 ? $match[0] : '';
    }
}
