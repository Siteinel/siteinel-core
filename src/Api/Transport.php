<?php

declare(strict_types=1);

namespace Siteinel\Core\Api;

/**
 * HTTP transport the adapter supplies (WP: wp_remote_request; Laravel: Http facade).
 * Must verify TLS certificates. Throws TransportException for network failures; returns any HTTP status.
 */
interface Transport
{
    /**
     * @param  array<string, string>  $headers
     *
     * @throws TransportException
     */
    public function send(string $method, string $url, array $headers, string $body, int $timeoutMs): TransportResponse;
}
