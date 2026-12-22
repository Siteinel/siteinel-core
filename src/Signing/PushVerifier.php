<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

use Siteinel\Core\Clock\Clock;
use Siteinel\Core\Clock\SystemClock;

/**
 * Client side: verifies an Ed25519-signed push from the App for this site's domain.
 */
final class PushVerifier
{
    private Clock $clock;

    public function __construct(
        private PublicKeyResolver $keys,
        private NonceStore $nonces,
        private string $siteDomain,
        ?Clock $clock = null,
        private int $windowSeconds = RequestVerifier::DEFAULT_WINDOW_SECONDS,
    ) {
        $this->clock = $clock ?? new SystemClock;
    }

    /**
     * @param  array<string, string|list<string>>  $headers
     * @param  string|null  $claimedDomain  The `domain` in the push body, when present.
     */
    public function verify(array $headers, string $method, string $path, string $body, ?string $claimedDomain = null): VerificationResult
    {
        $keyId = Headers::get($headers, Headers::APP_KEY);
        $timestamp = Headers::get($headers, Headers::TIMESTAMP);
        $nonce = Headers::get($headers, Headers::NONCE);
        $signature = Headers::get($headers, Headers::SIGNATURE);

        if ($keyId === null || $keyId === '' || $timestamp === null || $nonce === null || $nonce === '' || $signature === null || ! ctype_digit($timestamp)) {
            return VerificationResult::fail(VerificationError::MissingHeaders, $keyId);
        }

        if (abs($this->clock->now() - (int) $timestamp) > $this->windowSeconds) {
            return VerificationResult::fail(VerificationError::StaleTimestamp, $keyId);
        }

        if ($claimedDomain !== null && CanonicalRequest::normalizeDomain($claimedDomain) !== CanonicalRequest::normalizeDomain($this->siteDomain)) {
            return VerificationResult::fail(VerificationError::DomainMismatch, $keyId);
        }

        $publicKey = $this->keys->publicKey($keyId);
        if ($publicKey === null) {
            return VerificationResult::fail(VerificationError::UnknownKey, $keyId);
        }

        $canonical = new CanonicalRequest($method, $path, (int) $timestamp, $nonce, $this->siteDomain, $body);
        if (! Ed25519::verify($canonical->toString(), $signature, $publicKey)) {
            return VerificationResult::fail(VerificationError::BadSignature, $keyId);
        }

        if (! $this->nonces->remember('app:'.$keyId, $nonce, RequestVerifier::nonceTtl($this->windowSeconds))) {
            return VerificationResult::fail(VerificationError::ReplayedNonce, $keyId);
        }

        return VerificationResult::ok($keyId);
    }
}
