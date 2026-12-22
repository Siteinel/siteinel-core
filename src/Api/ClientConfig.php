<?php

declare(strict_types=1);

namespace Siteinel\Core\Api;

final class ClientConfig
{
    public const API_VERSION = 1;

    public const BACKGROUND_TIMEOUT_MS = 15000;

    /**
     * @param  string  $baseUrl  e.g. https://api.siteinel.com/api/v1
     * @param  string  $clientType  wp | laravel | inengine
     */
    public function __construct(
        public readonly string $baseUrl,
        public readonly string $domain,
        public readonly string $clientType,
        public readonly string $clientVersion,
    ) {}

    public function url(string $path): string
    {
        return rtrim($this->baseUrl, '/').'/'.ltrim($path, '/');
    }

    public function path(string $path): string
    {
        $base = parse_url($this->baseUrl, PHP_URL_PATH);

        return rtrim(is_string($base) ? $base : '', '/').'/'.ltrim($path, '/');
    }
}
