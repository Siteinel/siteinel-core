<?php

declare(strict_types=1);

namespace Siteinel\Core\SearchEngine;

use Siteinel\Core\Ip\IpAddress;
use Siteinel\Core\IpList\IpList;

/**
 * Verified search-engine allow path. The user agent alone is never trusted.
 *
 * 1. IP inside a search-engine range from the signed list: verified.
 * 2. Otherwise, if the UA claims a known crawler and FCrDNS is enabled: reverse lookup, check the
 *    operator's documented domain, then forward lookup must return the same IP. Results are cached.
 */
final class SearchEngineVerifier
{
    public const POSITIVE_TTL = 86400;

    public const NEGATIVE_TTL = 3600;

    public function __construct(
        private ?DnsResolver $dns = null,
        private ?VerificationCache $cache = null,
    ) {}

    public function check(string $ip, string $userAgent, ?IpList $list): SearchEngineCheck
    {
        $allow = $list?->matchAllow($ip);
        if ($allow !== null && $allow->category === 'search_engine') {
            return SearchEngineCheck::allowList($allow->operator);
        }

        $claimed = SearchEngines::claimedOperator($userAgent);
        if ($claimed === null || $this->dns === null) {
            return SearchEngineCheck::notVerified($claimed);
        }

        $address = IpAddress::tryParse($ip);
        if ($address === null) {
            return SearchEngineCheck::notVerified($claimed);
        }

        $cacheKey = $claimed.'|'.$address->toString();
        $cached = $this->cache?->get($cacheKey);
        if ($cached !== null) {
            return $cached ? SearchEngineCheck::reverseDns($claimed) : SearchEngineCheck::notVerified($claimed);
        }

        $verified = $this->forwardConfirmedReverseDns($address, $claimed);
        $this->cache?->put($cacheKey, $verified, $verified ? self::POSITIVE_TTL : self::NEGATIVE_TTL);

        return $verified ? SearchEngineCheck::reverseDns($claimed) : SearchEngineCheck::notVerified($claimed);
    }

    private function forwardConfirmedReverseDns(IpAddress $address, string $operator): bool
    {
        if ($this->dns === null) {
            return false;
        }

        $host = $this->dns->reverse($address->toString());
        if ($host === null || ! SearchEngines::hostBelongsTo($host, $operator)) {
            return false;
        }

        foreach ($this->dns->forward($host) as $forwardIp) {
            $forward = IpAddress::tryParse($forwardIp);
            if ($forward !== null && $forward->packed === $address->packed) {
                return true;
            }
        }

        return false;
    }
}
