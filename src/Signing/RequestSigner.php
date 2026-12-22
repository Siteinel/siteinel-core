<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

use Siteinel\Core\Clock\Clock;
use Siteinel\Core\Clock\SystemClock;

/**
 * Client side: HMAC-SHA256 signs a request to the App. The secret is never sent.
 */
final class RequestSigner
{
    private Clock $clock;

    public function __construct(?Clock $clock = null)
    {
        $this->clock = $clock ?? new SystemClock;
    }

    /**
     * @return array<string, string> Headers to add to the request.
     */
    public function sign(string $method, string $path, string $body, string $domain, string $keyId, string $secret, ?string $nonce = null): array
    {
        $timestamp = $this->clock->now();
        $nonce ??= Nonce::generate();
        $canonical = new CanonicalRequest($method, $path, $timestamp, $nonce, $domain, $body);

        return [
            Headers::KEY => $keyId,
            Headers::TIMESTAMP => (string) $timestamp,
            Headers::NONCE => $nonce,
            Headers::SIGNATURE => self::hmac($canonical, $secret),
        ];
    }

    public static function hmac(CanonicalRequest $canonical, string $secret): string
    {
        return hash_hmac('sha256', $canonical->toString(), $secret);
    }
}
