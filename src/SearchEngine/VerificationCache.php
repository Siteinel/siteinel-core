<?php

declare(strict_types=1);

namespace Siteinel\Core\SearchEngine;

/**
 * Caches FCrDNS results so a crawler's IP costs at most one DNS round trip per TTL.
 */
interface VerificationCache
{
    public function get(string $ip): ?bool;

    public function put(string $ip, bool $verified, int $ttlSeconds): void;
}
