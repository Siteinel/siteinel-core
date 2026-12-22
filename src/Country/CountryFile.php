<?php

declare(strict_types=1);

namespace Siteinel\Core\Country;

use Siteinel\Core\Ip\IpAddress;

/**
 * Which country an address belongs to, from one file that is searched without reading it into memory:
 * about 20 short reads for a visitor, however many networks it holds.
 *
 * Header: "SNC1", the version (7 bytes, "2026-12"), then the number of IPv4 and of IPv6 records (4 bytes each).
 * A record is where a network begins and its country; it ends where the next one begins. IPv4 has the whole
 * address (4 bytes), IPv6 the first 8 bytes, because nobody gets less than a /64. "--" is no country.
 */
final class CountryFile
{
    private const MAGIC = 'SNC1';

    private const HEADER = 19;

    private const NONE = '--';

    /** @param  resource  $handle */
    private function __construct(private $handle, public readonly string $version, private int $four, private int $six) {}

    /** The file, or null when it is missing, cut off or something else. */
    public static function open(string $path): ?self
    {
        $handle = is_file($path) ? @fopen($path, 'rb') : false;
        if ($handle === false) {
            return null;
        }
        $header = (string) fread($handle, self::HEADER);
        if (strlen($header) !== self::HEADER || ! str_starts_with($header, self::MAGIC)) {
            return null;
        }
        [$four, $six] = [self::number($header, 11), self::number($header, 15)];
        if ((fstat($handle)['size'] ?? 0) !== self::HEADER + $four * 6 + $six * 10) {
            return null;
        }

        return new self($handle, substr($header, 4, 7), $four, $six);
    }

    /** ISO code of the country, or null when it is not known. */
    public function country(string|IpAddress $ip): ?string
    {
        $address = $ip instanceof IpAddress ? $ip : IpAddress::tryParse($ip);
        if ($address === null) {
            return null;
        }
        [$count, $size, $start] = $address->version === 4 ? [$this->four, 4, self::HEADER] : [$this->six, 8, self::HEADER + $this->four * 6];
        $wanted = substr($address->packed, 0, $size);
        [$low, $high, $found] = [0, $count - 1, null];
        while ($low <= $high) {
            $middle = intdiv($low + $high, 2);
            if (fseek($this->handle, $start + $middle * ($size + 2)) !== 0) {
                return null;
            }
            $record = (string) fread($this->handle, $size + 2);
            if (strlen($record) !== $size + 2) {
                return null;
            }
            if (strcmp(substr($record, 0, $size), $wanted) <= 0) {
                [$found, $low] = [substr($record, $size), $middle + 1];
            } else {
                $high = $middle - 1;
            }
        }

        return $found === null || $found === self::NONE ? null : $found;
    }

    /**
     * Build the file.
     *
     * @param  iterable<array{string, string, string}>  $networks  First address, last address and country. In any order, without overlaps.
     * @param  string  $version  Year and month, "2026-12".
     */
    public static function build(iterable $networks, string $version): string
    {
        if (preg_match('/^\d{4}-\d{2}$/D', $version) !== 1) {
            throw new \InvalidArgumentException('The version is a year and a month, such as 2026-12.');
        }
        $starts = [4 => [], 6 => []];
        foreach ($networks as [$first, $last, $country]) {
            $from = IpAddress::tryParse($first);
            $to = IpAddress::tryParse($last);
            if ($from === null || $to === null || $from->version !== $to->version) {
                continue;
            }
            $size = $from->version === 4 ? 4 : 8;
            $country = Countries::code($country) ?? self::NONE;
            // What a network does not cover belongs to nobody, until another one begins there.
            $starts[$from->version][bin2hex(substr($from->packed, 0, $size))] = $country;
            $next = self::after(substr($to->packed, 0, $size));
            if ($next !== null) {
                $starts[$from->version][bin2hex($next)] ??= self::NONE;
            }
        }
        $records = [4 => '', 6 => ''];
        $counts = [4 => 0, 6 => 0];
        foreach ($starts as $family => $list) {
            ksort($list, SORT_STRING);
            $previous = self::NONE;
            foreach ($list as $start => $country) {
                if ($country !== $previous) {
                    $records[$family] .= hex2bin(str_pad((string) $start, $family === 4 ? 8 : 16, '0', STR_PAD_LEFT)).$country;
                    $counts[$family]++;
                    $previous = $country;
                }
            }
        }

        return self::MAGIC.$version.pack('NN', $counts[4], $counts[6]).$records[4].$records[6];
    }

    /** The address after this one, or null after the last. */
    private static function after(string $packed): ?string
    {
        for ($i = strlen($packed) - 1; $i >= 0; $i--) {
            if ($packed[$i] !== "\xff") {
                $packed[$i] = chr((ord($packed[$i]) + 1) % 256);

                return $packed;
            }
            $packed[$i] = "\0";
        }

        return null;
    }

    private static function number(string $bytes, int $offset): int
    {
        $number = unpack('N', $bytes, $offset);

        return is_array($number) ? (int) $number[1] : 0;
    }
}
