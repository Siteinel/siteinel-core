<?php

declare(strict_types=1);

namespace Siteinel\Core\Behavior;

/**
 * Per-IP rolling counters (WP: transients/object cache; Laravel: cache).
 */
interface CounterStore
{
    /** Count one hit for $ip/$bucket and return the hits inside the last $windowSeconds. */
    public function hit(string $ip, string $bucket, int $windowSeconds, int $now): int;

    /** Hits inside the last $windowSeconds, without adding one. */
    public function count(string $ip, string $bucket, int $windowSeconds, int $now): int;

    /** Record a distinct value (e.g. a path) and return how many distinct values were seen in the window. */
    public function distinct(string $ip, string $bucket, string $value, int $windowSeconds, int $now): int;
}
