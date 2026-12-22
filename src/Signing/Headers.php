<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

/**
 * Header names from the v1 API contract (Documentation/Design/API.md, Auth).
 */
final class Headers
{
    public const KEY = 'X-Siteinel-Key';

    public const APP_KEY = 'X-Siteinel-App-Key';

    public const TIMESTAMP = 'X-Siteinel-Timestamp';

    public const NONCE = 'X-Siteinel-Nonce';

    public const SIGNATURE = 'X-Siteinel-Signature';

    /**
     * Case-insensitive header lookup. Values may be strings or lists (PSR-7 / Laravel style).
     *
     * @param  array<string, string|list<string>>  $headers
     */
    public static function get(array $headers, string $name): ?string
    {
        foreach ($headers as $key => $value) {
            if (strcasecmp((string) $key, $name) === 0) {
                $value = is_array($value) ? ($value[0] ?? null) : $value;

                return $value === null ? null : trim($value);
            }
        }

        return null;
    }
}
