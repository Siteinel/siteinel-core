<?php

declare(strict_types=1);

namespace Siteinel\Core\SearchEngine;

final class SystemDnsResolver implements DnsResolver
{
    public function reverse(string $ip): ?string
    {
        $host = @gethostbyaddr($ip);

        return ($host === false || $host === $ip) ? null : rtrim(strtolower($host), '.');
    }

    public function forward(string $host): array
    {
        $records = @dns_get_record($host, DNS_A | DNS_AAAA);
        if ($records === false) {
            return [];
        }

        $ips = [];
        foreach ($records as $record) {
            $ip = $record['ip'] ?? $record['ipv6'] ?? null;
            if (is_string($ip)) {
                $ips[] = $ip;
            }
        }

        return $ips;
    }
}
