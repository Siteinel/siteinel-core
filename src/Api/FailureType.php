<?php

declare(strict_types=1);

namespace Siteinel\Core\Api;

/**
 * `error_type` values for client_failures (API.md, Client failures).
 */
enum FailureType: string
{
    case Timeout = 'timeout';
    case Dns = 'dns';
    case Tls = 'tls';
    case Connect = 'connect';
    case Http5xx = 'http_5xx';
    case Http4xx = 'http_4xx';
    case InvalidSignature = 'invalid_signature';
    case Other = 'other';
}
