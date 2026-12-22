<?php

declare(strict_types=1);

namespace Siteinel\Core\Behavior;

/**
 * Turns raw requests into browsing signals: bursts, path breadth, asset scraping and UA anomalies.
 * Requests by tools, whatever their names, count together for an address and have lower limits.
 * A signal fires when its threshold is reached, then at most once per window while it stays reached,
 * not on every request after (and not again just because a rolling count dipped and re-crossed).
 */
final class BrowsingMonitor
{
    private const TOOL_AGENTS = ['python-requests', 'python-urllib', 'aiohttp', 'httpx', 'go-http-client', 'curl/', 'wget/', 'libwww-perl', 'java/', 'okhttp', 'scrapy', 'headlesschrome', 'phantomjs', 'node-fetch', 'axios/'];

    /** @param  list<string>  $toolAgents  More parts of tools' user agents ({@see Detection}). */
    public function __construct(
        private CounterStore $counters,
        private Thresholds $thresholds = new Thresholds,
        private array $toolAgents = [],
    ) {}

    /**
     * @param  bool  $verifiedSearchEngine  Verified crawlers are never reported as bad.
     * @return list<Event>
     */
    public function observe(string $ip, string $userAgent, string $path, bool $isAsset, int $now, bool $verifiedSearchEngine = false): array
    {
        if ($verifiedSearchEngine) {
            return [];
        }

        $t = $this->thresholds;
        $signals = [];

        $hits = $this->counters->hit($ip, 'all', $t->burstWindowSeconds, $now);
        if ($hits >= $t->burstRequests && $this->firstInWindow($ip, 'burst', $t->burstWindowSeconds, $now)) {
            $signals[] = Event::make(EventType::PathBurst, $ip, $userAgent, $path, $now, ['count' => $hits, 'window_s' => $t->burstWindowSeconds]);
        }

        $breadth = $this->counters->distinct($ip, 'paths', Event::cleanPath($path), $t->breadthWindowSeconds, $now);
        if ($breadth >= $t->breadthPaths && $this->firstInWindow($ip, 'breadth', $t->breadthWindowSeconds, $now)) {
            $signals[] = Event::make(EventType::PathBurst, $ip, $userAgent, $path, $now, ['distinct_paths' => $breadth, 'window_s' => $t->breadthWindowSeconds]);
        }

        if ($isAsset) {
            $assets = $this->counters->hit($ip, 'assets', $t->assetWindowSeconds, $now);
            if ($assets >= $t->assetRequests && $this->firstInWindow($ip, 'assets', $t->assetWindowSeconds, $now)) {
                $signals[] = Event::make(EventType::AssetScrape, $ip, $userAgent, $path, $now, ['count' => $assets, 'window_s' => $t->assetWindowSeconds]);
            }
        }

        $tool = self::toolName($userAgent, $this->toolAgents);
        if ($tool !== null) {
            if ($this->firstInWindow($ip, 'ua_anomaly', 3600, $now)) {
                $signals[] = Event::make(EventType::UaAnomaly, $ip, $userAgent, $path, $now);
            }
            $byTools = $this->counters->hit($ip, 'tools', $t->breadthWindowSeconds, $now);
            if ($byTools >= $t->toolRequests && $this->firstInWindow($ip, 'tools', $t->breadthWindowSeconds, $now)) {
                $signals[] = Event::make(EventType::PathBurst, $ip, $userAgent, $path, $now, ['count' => $byTools, 'window_s' => $t->breadthWindowSeconds]);
            }
            $kinds = $this->counters->distinct($ip, 'tool_kinds', $tool, 3600, $now);
            if ($kinds >= $t->toolKinds && $this->firstInWindow($ip, 'tool_kinds', 3600, $now)) {
                $signals[] = Event::make(EventType::AgentMix, $ip, $userAgent, $path, $now, ['count' => $kinds, 'window_s' => 3600]);
            }
        }

        return array_values(array_filter($signals));
    }

    /**
     * True the first time it is asked for this signal in the current fixed window. The latch is keyed
     * by window number, so sustained traffic cannot hold it shut the way a rolling count would.
     */
    private function firstInWindow(string $ip, string $signal, int $windowSeconds, int $now): bool
    {
        $window = max(1, $windowSeconds);

        return $this->counters->hit($ip, 'fired:'.$signal.':'.intdiv($now, $window), $window, $now) === 1;
    }

    /** @param  list<string>  $toolAgents  On top of the built-in ones. */
    public static function isAnomalousAgent(string $userAgent, array $toolAgents = []): bool
    {
        return self::toolName($userAgent, $toolAgents) !== null;
    }

    /**
     * The tool a user agent names, "none" when it is empty, or null for anything else.
     *
     * @param  list<string>  $toolAgents  On top of the built-in ones.
     */
    public static function toolName(string $userAgent, array $toolAgents = []): ?string
    {
        $ua = strtolower(trim($userAgent));
        if ($ua === '' || $ua === '-') {
            return 'none';
        }
        foreach ([...self::TOOL_AGENTS, ...$toolAgents] as $needle) {
            if (str_contains($ua, $needle)) {
                return $needle;
            }
        }

        return null;
    }
}
