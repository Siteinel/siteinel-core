<?php

declare(strict_types=1);

namespace Siteinel\Core\SearchEngine;

/**
 * Crawlers whose operators document reverse-DNS verification.
 */
final class SearchEngines
{
    /**
     * Never add googleusercontent.com: every Google Cloud VM gets a *.bc.googleusercontent.com
     * PTR that forward-confirms, so anyone on GCP could pass as Googlebot.
     *
     * @var array<string, array{ua: list<string>, hosts: list<string>}>
     */
    public const OPERATORS = [
        'google' => ['ua' => ['googlebot', 'google-inspectiontool', 'googleother', 'storebot-google', 'adsbot-google', 'mediapartners-google'], 'hosts' => ['googlebot.com', 'google.com']],
        'bing' => ['ua' => ['bingbot', 'msnbot', 'bingpreview', 'adidxbot'], 'hosts' => ['search.msn.com']],
        'apple' => ['ua' => ['applebot'], 'hosts' => ['applebot.apple.com']],
        'yandex' => ['ua' => ['yandexbot', 'yandex.com/bots'], 'hosts' => ['yandex.ru', 'yandex.net', 'yandex.com']],
    ];

    /** The operator a user agent claims to be, if any. */
    public static function claimedOperator(string $userAgent): ?string
    {
        $ua = strtolower($userAgent);
        foreach (self::OPERATORS as $operator => $spec) {
            foreach ($spec['ua'] as $needle) {
                if (str_contains($ua, $needle)) {
                    return $operator;
                }
            }
        }

        return null;
    }

    public static function hostBelongsTo(string $host, string $operator): bool
    {
        $host = rtrim(strtolower($host), '.');
        foreach (self::OPERATORS[$operator]['hosts'] ?? [] as $suffix) {
            if ($host === $suffix || str_ends_with($host, '.'.$suffix)) {
                return true;
            }
        }

        return false;
    }
}
