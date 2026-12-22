<?php

declare(strict_types=1);

namespace Siteinel\Core\UserAgent;

/**
 * Matches crawler names in a user agent, as whole tokens in any letter case.
 */
final class ProductTokens
{
    /** Words found in ordinary browser user agents: a delivered token matching one would block people. */
    private const BROWSER_SAMPLE = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; Macintosh; Intel Mac OS X 10_15_7; iPhone; iPad; CPU iPhone OS 18_0 like Mac OS X; X11; CrOS; Linux x86_64; Android 15; Mobile; rv:145.0; wv; compatible) AppleWebKit/537.36 (KHTML, like Gecko) Version/18.0 Chrome/143.0.0.0 CriOS/143 FxiOS/145 Gecko/20100101 Firefox/145.0 SamsungBrowser/28 Mobile/15E148 Safari/604.1 Edg/143.0 EdgA/143 EdgiOS/143 OPR/120 Vivaldi/7 Brave DuckDuckGo/7';

    /** @var array<string, bool> */
    private static array $safe = [];

    /** @param  list<string>  $tokens */
    public static function contains(string $userAgent, array $tokens): bool
    {
        if ($tokens === []) {
            return false;
        }
        $names = implode('|', array_map(static fn (string $token): string => preg_quote($token, '~'), $tokens));

        return preg_match('~(?<![a-z0-9])(?:'.$names.')(?![a-z0-9])~i', $userAgent) === 1;
    }

    /** Whether a delivered name is well formed and not part of a browser user agent. */
    public static function isSafe(string $token): bool
    {
        return self::$safe[$token] ??= preg_match('/^[a-z0-9][a-z0-9._-]{2,62}[a-z0-9]$/iD', $token) === 1
            && ! self::contains(self::BROWSER_SAMPLE, [$token]);
    }
}
