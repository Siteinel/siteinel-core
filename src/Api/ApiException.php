<?php

declare(strict_types=1);

namespace Siteinel\Core\Api;

use RuntimeException;

/**
 * The App answered with an error (common error shape) or the network failed.
 */
final class ApiException extends RuntimeException
{
    /** No credentials stored yet: the site has not completed the handshake. */
    public const NOT_CONNECTED = 'not_connected';

    /** The payload could not be encoded as JSON; nothing was sent. */
    public const INVALID_PAYLOAD = 'invalid_payload';

    /** @param  array<string, mixed>  $payload */
    public function __construct(
        public readonly string $error,
        public readonly int $status,
        public readonly FailureType $failureType,
        public readonly array $payload = [],
    ) {
        parent::__construct(is_string($payload['message'] ?? null) ? $payload['message'] : $error);
    }

    public function isUpgradeRequired(): bool
    {
        return $this->error === 'upgrade_required';
    }

    public function isPlanRequired(): bool
    {
        return $this->error === 'plan_required';
    }

    public function isNotConnected(): bool
    {
        return $this->error === self::NOT_CONNECTED;
    }

    /**
     * Network-level, 3xx or 5xx: no answer from the App; callers fail open. A redirect comes from
     * something in front of the App (wrong base URL, proxy, parking page) and is never followed.
     * Local refusals (not connected, unencodable payload) also carry status 0 but never reached the network.
     */
    public function isUnreachable(): bool
    {
        if ($this->error === self::NOT_CONNECTED || $this->error === self::INVALID_PAYLOAD) {
            return false;
        }

        return $this->status < 400 || $this->status >= 500;
    }
}
