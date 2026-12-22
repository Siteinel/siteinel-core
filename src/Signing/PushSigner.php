<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

use Siteinel\Core\Clock\Clock;
use Siteinel\Core\Clock\SystemClock;

/**
 * App side: Ed25519-signs a push to a client site.
 */
final class PushSigner
{
    private Clock $clock;

    public function __construct(
        private string $appKeyId,
        private string $secretKeyB64,
        ?Clock $clock = null,
    ) {
        $this->clock = $clock ?? new SystemClock;
    }

    /** @return array<string, string> */
    public function sign(string $method, string $path, string $body, string $domain, ?string $nonce = null): array
    {
        $timestamp = $this->clock->now();
        $nonce ??= Nonce::generate();
        $canonical = new CanonicalRequest($method, $path, $timestamp, $nonce, $domain, $body);

        return [
            Headers::APP_KEY => $this->appKeyId,
            Headers::TIMESTAMP => (string) $timestamp,
            Headers::NONCE => $nonce,
            Headers::SIGNATURE => Ed25519::sign($canonical->toString(), $this->secretKeyB64),
        ];
    }
}
