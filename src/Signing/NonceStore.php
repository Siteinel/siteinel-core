<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

/**
 * Replay guard. Hosts back this with a cache or a table (App: api_nonces; WP: transients).
 */
interface NonceStore
{
    /**
     * Record the nonce for $ttlSeconds. Returns false when it was already recorded (a replay).
     */
    public function remember(string $scope, string $nonce, int $ttlSeconds): bool;
}
