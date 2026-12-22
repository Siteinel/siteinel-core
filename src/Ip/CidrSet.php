<?php

declare(strict_types=1);

namespace Siteinel\Core\Ip;

/**
 * Longest-prefix-match lookup over many CIDRs.
 *
 * Entries are bucketed by version and prefix length in hash maps keyed by the masked network,
 * so a lookup is at most one hash probe per distinct prefix length (most specific first).
 *
 * @template T
 */
final class CidrSet
{
    /** @var array<int, array<int, array<string, T>>> version => prefix => network => value */
    private array $buckets = [4 => [], 6 => []];

    /** @var array<int, list<int>> version => prefixes, most specific first */
    private array $prefixes = [4 => [], 6 => []];

    private int $count = 0;

    /** @param T $value */
    public function add(Cidr $cidr, mixed $value): void
    {
        if (! isset($this->buckets[$cidr->version][$cidr->prefix][$cidr->network])) {
            $this->count++;
        }
        $this->buckets[$cidr->version][$cidr->prefix][$cidr->network] = $value;

        if (! in_array($cidr->prefix, $this->prefixes[$cidr->version], true)) {
            $this->prefixes[$cidr->version][] = $cidr->prefix;
            rsort($this->prefixes[$cidr->version]);
        }
    }

    public function remove(Cidr $cidr): void
    {
        if (isset($this->buckets[$cidr->version][$cidr->prefix][$cidr->network])) {
            unset($this->buckets[$cidr->version][$cidr->prefix][$cidr->network]);
            $this->count--;
        }
    }

    /** @return T|null The value of the most specific matching CIDR. */
    public function match(IpAddress $ip): mixed
    {
        foreach ($this->prefixes[$ip->version] as $prefix) {
            $bucket = $this->buckets[$ip->version][$prefix] ?? [];
            if ($bucket === []) {
                continue;
            }
            $network = Cidr::mask($ip->packed, $prefix);
            if (isset($bucket[$network])) {
                return $bucket[$network];
            }
        }

        return null;
    }

    public function count(): int
    {
        return $this->count;
    }
}
