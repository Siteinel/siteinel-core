<?php

declare(strict_types=1);

namespace Siteinel\Core\Api;

final class TransportResponse
{
    /** @param  array<string, string>  $headers */
    public function __construct(
        public readonly int $status,
        public readonly string $body,
        public readonly array $headers = [],
    ) {}

    /** @return array<string, mixed>|null */
    public function json(): ?array
    {
        if ($this->body === '') {
            return null;
        }
        $decoded = json_decode($this->body, true);

        return is_array($decoded) ? $decoded : null;
    }
}
