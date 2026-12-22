<?php

declare(strict_types=1);

namespace Siteinel\Core\SearchEngine;

interface DnsResolver
{
    /** PTR lookup; null when there is no reverse record. */
    public function reverse(string $ip): ?string;

    /** @return list<string> A and AAAA addresses for the host. */
    public function forward(string $host): array;
}
