<?php

declare(strict_types=1);

namespace Siteinel\Core\SearchEngine;

use Siteinel\Core\IpList\IpList;
use Siteinel\Core\UserAgent\ProductTokens;

/**
 * Search-engine names a site can refuse ("block web search engines", every plan). The known ones are built
 * in, so the setting works without an account; the signed list can add newer ones
 * ({@see IpList::$searchAgents}). Like AI names, a match can only get a request refused. Allowing a
 * search engine still takes a verified address.
 */
final class SearchAgents
{
    /** Kept the same as `names` in the App's config/search-agents.php; a test there compares them. */
    public const NAMES = [
        'Googlebot',
        'bingbot',
        'msnbot',
        'DuckDuckBot',
        'Applebot',
        'YandexBot',
        'Baiduspider',
        'Slurp',
        'SeznamBot',
        'PetalBot',
        'Qwantbot',
        'MojeekBot',
        'Yeti',
        'Amzn-SearchBot',
        'Amzn-User',
    ];

    /** @param  list<string>  $delivered  Names from the site's list, on top of {@see self::NAMES}. */
    public static function matches(string $userAgent, array $delivered): bool
    {
        return ProductTokens::contains($userAgent, [...self::NAMES, ...$delivered]);
    }

    public static function isUsableToken(string $token): bool
    {
        return ProductTokens::isSafe($token);
    }
}
