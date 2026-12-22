<?php

declare(strict_types=1);

namespace Siteinel\Core\Challenge;

/**
 * Short-lived allow cookie after a passed challenge, bound to the visitor IP and the site secret.
 */
final class AllowToken
{
    public const COOKIE = 'siteinel_allow';

    public const DEFAULT_TTL = 1800;

    public function __construct(private string $siteSecret) {}

    public function issue(string $ip, int $now, int $ttl = self::DEFAULT_TTL): string
    {
        return SignedToken::encode(['v' => 1, 'ip' => SignedToken::ipHash($ip, $this->siteSecret), 'exp' => $now + $ttl], $this->siteSecret, 'allow');
    }

    public function isValid(?string $token, string $ip, int $now): bool
    {
        if ($token === null || $token === '') {
            return false;
        }
        $payload = SignedToken::decode($token, $this->siteSecret, 'allow');

        return $payload !== null
            && ($payload['ip'] ?? null) === SignedToken::ipHash($ip, $this->siteSecret)
            && is_int($payload['exp'] ?? null)
            && $payload['exp'] > $now;
    }
}
