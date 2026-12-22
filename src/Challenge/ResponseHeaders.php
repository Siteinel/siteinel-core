<?php

declare(strict_types=1);

namespace Siteinel\Core\Challenge;

/**
 * Headers for every challenge and 403 response so page caches and CDNs never store them.
 */
final class ResponseHeaders
{
    /** @return array<string, string> */
    public static function noStore(): array
    {
        return [
            'Cache-Control' => 'no-store, private, max-age=0',
            'Pragma' => 'no-cache',
            'Expires' => '0',
            'Vary' => 'Cookie, User-Agent',
            'X-Robots-Tag' => 'noindex, nofollow',
        ];
    }
}
