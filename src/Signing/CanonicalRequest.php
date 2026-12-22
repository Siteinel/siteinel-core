<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

/**
 * The string both sides sign: METHOD\nPATH\nTIMESTAMP\nNONCE\nDOMAIN\nSHA256(body).
 */
final class CanonicalRequest
{
    public function __construct(
        public readonly string $method,
        public readonly string $path,
        public readonly int $timestamp,
        public readonly string $nonce,
        public readonly string $domain,
        public readonly string $body,
    ) {}

    public function toString(): string
    {
        return implode("\n", [
            strtoupper($this->method),
            self::normalizePath($this->path),
            (string) $this->timestamp,
            $this->nonce,
            self::normalizeDomain($this->domain),
            hash('sha256', $this->body),
        ]);
    }

    /** Path only: the query string is never part of the signature. */
    public static function normalizePath(string $path): string
    {
        $path = explode('?', $path, 2)[0];

        return '/'.ltrim($path, '/');
    }

    public static function normalizeDomain(string $domain): string
    {
        return rtrim(strtolower(trim($domain)), '.');
    }
}
