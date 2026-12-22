<?php

declare(strict_types=1);

namespace Siteinel\Core\Challenge;

/**
 * Compact HMAC-SHA256 token: base64url(json payload) . "." . base64url(mac).
 */
final class SignedToken
{
    /** @param  array<string, mixed>  $payload */
    public static function encode(array $payload, string $key, string $extra = ''): string
    {
        $body = self::b64((string) json_encode($payload, JSON_UNESCAPED_SLASHES));

        return $body.'.'.self::b64(hash_hmac('sha256', $body.$extra, $key, true));
    }

    /** @return array<string, mixed>|null */
    public static function decode(string $token, string $key, string $extra = ''): ?array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 2) {
            return null;
        }
        [$body, $mac] = $parts;
        if (! hash_equals(self::b64(hash_hmac('sha256', $body.$extra, $key, true)), $mac)) {
            return null;
        }
        $json = base64_decode(strtr($body, '-_', '+/'), true);
        $payload = $json === false ? null : json_decode($json, true);

        return is_array($payload) ? $payload : null;
    }

    public static function ipHash(string $ip, string $key): string
    {
        return substr(hash_hmac('sha256', 'ip|'.$ip, $key), 0, 32);
    }

    private static function b64(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }
}
