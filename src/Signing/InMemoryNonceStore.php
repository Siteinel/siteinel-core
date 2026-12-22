<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

use Siteinel\Core\Clock\Clock;
use Siteinel\Core\Clock\SystemClock;

final class InMemoryNonceStore implements NonceStore
{
    /** @var array<string, int> key => expiry */
    private array $seen = [];

    private Clock $clock;

    public function __construct(?Clock $clock = null)
    {
        $this->clock = $clock ?? new SystemClock;
    }

    public function remember(string $scope, string $nonce, int $ttlSeconds): bool
    {
        $now = $this->clock->now();
        $this->seen = array_filter($this->seen, static fn (int $expiry): bool => $expiry > $now);

        $key = $scope."\0".$nonce;
        if (isset($this->seen[$key])) {
            return false;
        }

        $this->seen[$key] = $now + $ttlSeconds;

        return true;
    }
}
