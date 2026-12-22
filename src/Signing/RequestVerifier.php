<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

use Siteinel\Core\Clock\Clock;
use Siteinel\Core\Clock\SystemClock;

/**
 * App side: verifies a client's HMAC-signed request.
 *
 * Order: headers, timestamp window, key lookup, retired key, signature, then the nonce,
 * so a forged request cannot burn a real client's nonce.
 */
final class RequestVerifier
{
    public const DEFAULT_WINDOW_SECONDS = 300;

    /**
     * How long a nonce must be remembered. A timestamp at the future edge (now + window)
     * stays acceptable until now + 2 * window inclusive, and stores evict at expiry,
     * so keep it one second past that.
     */
    public static function nonceTtl(int $windowSeconds): int
    {
        return $windowSeconds * 2 + 1;
    }

    private Clock $clock;

    public function __construct(
        private SecretResolver $secrets,
        private NonceStore $nonces,
        ?Clock $clock = null,
        private int $windowSeconds = self::DEFAULT_WINDOW_SECONDS,
    ) {
        $this->clock = $clock ?? new SystemClock;
    }

    /**
     * @param  array<string, string|list<string>>  $headers
     * @param  string|null  $claimedDomain  The `domain` in the request envelope, when present.
     */
    public function verify(array $headers, string $method, string $path, string $body, ?string $claimedDomain = null): VerificationResult
    {
        $keyId = Headers::get($headers, Headers::KEY);
        $timestamp = Headers::get($headers, Headers::TIMESTAMP);
        $nonce = Headers::get($headers, Headers::NONCE);
        $signature = Headers::get($headers, Headers::SIGNATURE);

        if ($keyId === null || $keyId === '' || $timestamp === null || $nonce === null || $nonce === '' || $signature === null || ! ctype_digit($timestamp)) {
            return VerificationResult::fail(VerificationError::MissingHeaders, $keyId);
        }

        if (abs($this->clock->now() - (int) $timestamp) > $this->windowSeconds) {
            return VerificationResult::fail(VerificationError::StaleTimestamp, $keyId);
        }

        $secret = $this->secrets->resolve($keyId);
        if ($secret === null) {
            return VerificationResult::fail(VerificationError::UnknownKey, $keyId);
        }

        if ($claimedDomain !== null && CanonicalRequest::normalizeDomain($claimedDomain) !== CanonicalRequest::normalizeDomain($secret->domain)) {
            return VerificationResult::fail(VerificationError::DomainMismatch, $keyId);
        }

        $canonical = new CanonicalRequest($method, $path, (int) $timestamp, $nonce, $secret->domain, $body);
        if (! hash_equals(RequestSigner::hmac($canonical, $secret->secret), strtolower($signature))) {
            return VerificationResult::fail(VerificationError::BadSignature, $keyId);
        }

        // A correctly signed call with a retired secret means the chain forked: a copied credential.
        if ($secret->retired) {
            return VerificationResult::fail(VerificationError::SecretRetired, $keyId);
        }

        if (! $this->nonces->remember($keyId, $nonce, self::nonceTtl($this->windowSeconds))) {
            return VerificationResult::fail(VerificationError::ReplayedNonce, $keyId);
        }

        return VerificationResult::ok($keyId);
    }
}
