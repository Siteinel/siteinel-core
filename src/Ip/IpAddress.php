<?php

declare(strict_types=1);

namespace Siteinel\Core\Ip;

use InvalidArgumentException;

/**
 * An IPv4 or IPv6 address in packed binary form. IPv4-mapped IPv6 (::ffff:a.b.c.d) is treated as IPv4.
 */
final class IpAddress
{
    private function __construct(
        public readonly string $packed,
        public readonly int $version,
    ) {}

    public static function parse(string $ip): self
    {
        $packed = self::tryPack($ip);
        if ($packed === null) {
            throw new InvalidArgumentException("Invalid IP address: {$ip}");
        }

        return new self($packed, strlen($packed) === 4 ? 4 : 6);
    }

    public static function tryParse(string $ip): ?self
    {
        $packed = self::tryPack($ip);

        return $packed === null ? null : new self($packed, strlen($packed) === 4 ? 4 : 6);
    }

    public function toString(): string
    {
        return (string) inet_ntop($this->packed);
    }

    private static function tryPack(string $ip): ?string
    {
        $ip = trim($ip);
        if (str_starts_with($ip, '[') && str_ends_with($ip, ']')) {
            $ip = substr($ip, 1, -1);
        }
        // Zone ids (fe80::1%eth0) are local-only; drop them.
        $ip = explode('%', $ip, 2)[0];

        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $packed = inet_pton($ip);
        if ($packed === false) {
            return null;
        }

        if (strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10)."\xff\xff")) {
            return substr($packed, 12);
        }

        return $packed;
    }
}
