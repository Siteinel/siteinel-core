<?php

declare(strict_types=1);

namespace Siteinel\Core\Ip;

use InvalidArgumentException;

/**
 * A network in CIDR form. A bare address is a /32 (IPv4) or /128 (IPv6).
 */
final class Cidr
{
    private function __construct(
        public readonly string $network,
        public readonly int $prefix,
        public readonly int $version,
    ) {}

    public static function parse(string $cidr): self
    {
        $parts = explode('/', trim($cidr), 2);
        $address = IpAddress::tryParse($parts[0]);
        if ($address === null) {
            throw new InvalidArgumentException("Invalid CIDR: {$cidr}");
        }

        $writtenAsV6 = str_contains($parts[0], ':');
        $max = $writtenAsV6 ? 128 : 32;
        $prefix = $address->version === 4 ? 32 : 128;
        if (isset($parts[1])) {
            if (! ctype_digit($parts[1]) || (int) $parts[1] > $max) {
                throw new InvalidArgumentException("Invalid CIDR prefix: {$cidr}");
            }
            $prefix = (int) $parts[1];
            // An IPv4-mapped IPv6 prefix (::ffff:203.0.113.0/120) maps onto the IPv4 prefix (/24).
            // Below /96 it would reach outside ::ffff:0:0/96, so it is not an IPv4 network at all.
            if ($address->version === 4 && $writtenAsV6) {
                if ($prefix < 96) {
                    throw new InvalidArgumentException("Invalid IPv4-mapped CIDR prefix: {$cidr}");
                }
                $prefix -= 96;
            }
        }

        return new self(self::mask($address->packed, $prefix), $prefix, $address->version);
    }

    public static function tryParse(string $cidr): ?self
    {
        try {
            return self::parse($cidr);
        } catch (InvalidArgumentException) {
            return null;
        }
    }

    public function contains(IpAddress $ip): bool
    {
        return $ip->version === $this->version && self::mask($ip->packed, $this->prefix) === $this->network;
    }

    public function toString(): string
    {
        return inet_ntop($this->network).'/'.$this->prefix;
    }

    /** Zero every bit after the first $prefix bits. */
    public static function mask(string $packed, int $prefix): string
    {
        $bytes = intdiv($prefix, 8);
        $bits = $prefix % 8;
        $out = substr($packed, 0, $bytes);
        if ($bits > 0) {
            $out .= chr(ord($packed[$bytes]) & (0xFF << (8 - $bits)) & 0xFF);
            $bytes++;
        }

        return str_pad($out, strlen($packed), "\0");
    }
}
