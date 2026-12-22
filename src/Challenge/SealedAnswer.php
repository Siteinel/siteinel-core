<?php

declare(strict_types=1);

namespace Siteinel\Core\Challenge;

/**
 * Turns a choice into a value only this site can read, so the form does not show which button says what.
 * Encrypted with HMAC-SHA256 in counter mode and authenticated. Every value is different and equally long.
 */
final class SealedAnswer
{
    private const PREFIX = 's1-';

    private const SIZE = 64;

    public static function seal(string $answer, string $secret): string
    {
        $nonce = random_bytes(12);
        $text = str_pad(substr($answer, 0, self::SIZE), self::SIZE, "\0") ^ self::stream($nonce, $secret);

        return self::PREFIX.rtrim(strtr(base64_encode($nonce.$text.self::mac($nonce.$text, $secret)), '+/', '-_'), '=');
    }

    /** The choice, or the value itself when it is not sealed (typed by hand). Null when it was tampered with. */
    public static function open(string $value, string $secret): ?string
    {
        if (! str_starts_with($value, self::PREFIX)) {
            return $value;
        }
        $raw = base64_decode(strtr(substr($value, strlen(self::PREFIX)), '-_', '+/'), true);
        if ($raw === false || strlen($raw) !== 12 + self::SIZE + 16 || ! hash_equals(self::mac(substr($raw, 0, -16), $secret), substr($raw, -16))) {
            return null;
        }

        return rtrim(substr($raw, 12, self::SIZE) ^ self::stream(substr($raw, 0, 12), $secret), "\0");
    }

    private static function stream(string $nonce, string $secret): string
    {
        $key = hash_hmac('sha256', 'sealed-answer', $secret, true);

        return hash_hmac('sha256', $nonce.'0', $key, true).hash_hmac('sha256', $nonce.'1', $key, true);
    }

    private static function mac(string $data, string $secret): string
    {
        return substr(hash_hmac('sha256', $data, hash_hmac('sha256', 'sealed-answer-mac', $secret, true), true), 0, 16);
    }
}
