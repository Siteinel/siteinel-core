<?php

declare(strict_types=1);

namespace Siteinel\Core\Behavior;

use InvalidArgumentException;

/**
 * How the behavior check judges visitors: what each sign is worth and where the limits are. The
 * defaults ship with every client and work without an account; a signed list may deliver other
 * values with its policy, so they can change without a client release.
 */
final class Detection
{
    /** Uptime monitors, webhooks and API clients raise bursts and tool names honestly: never enough alone. */
    public const POINTS = [
        'automation' => 3,
        'honeypot_hit' => 3,
        'header_mismatch' => 2,
        'path_burst' => 2,
        'asset_scrape' => 2,
        'no_script' => 1,
        'ua_anomaly' => 1,
        'agent_mix' => 2,
    ];

    public const THRESHOLD = 3;

    public const PAGES_WITHOUT_SCRIPT = 5;

    public const POINTER_JUMPS = 2;

    /** Pages opened one after another while nobody touched mouse, keyboard or screen. */
    public const IDLE_PAGES = 8;

    /** What an address that the list says to watch brings along, once it behaves oddly as well. */
    public const LISTED_POINTS = 1;

    /** Lowest and highest accepted value. A mistake must not send every reader to a captcha. */
    public const LIMITS = [
        'points' => [0, 10],
        'threshold' => [2, 30],
        'pages_without_script' => [2, 100],
        'pointer_jumps' => [1, 100],
        'idle_pages' => [8, 1000],
        'burst_requests' => [10, 1000],
        'burst_window_s' => [1, 60],
        'breadth_paths' => [10, 1000],
        'breadth_window_s' => [10, 600],
        'asset_requests' => [20, 5000],
        'asset_window_s' => [10, 600],
        'tool_requests' => [5, 1000],
        'tool_kinds' => [2, 50],
        'listed_points' => [0, 10],
    ];

    private const MAX_TOOLS = 100;

    /**
     * @param  array<string, int>  $points  By event type; a type that is missing is worth nothing.
     * @param  list<string>  $toolAgents  Parts of tools' user agents, on top of the built-in ones.
     */
    public function __construct(
        public readonly array $points = self::POINTS,
        public readonly int $threshold = self::THRESHOLD,
        public readonly int $pagesWithoutScript = self::PAGES_WITHOUT_SCRIPT,
        public readonly int $pointerJumps = self::POINTER_JUMPS,
        public readonly Thresholds $thresholds = new Thresholds,
        public readonly array $toolAgents = [],
        public readonly int $listedPoints = self::LISTED_POINTS,
        public readonly int $idlePages = self::IDLE_PAGES,
    ) {}

    public function pointsFor(string $type): int
    {
        return $this->points[$type] ?? 0;
    }

    /**
     * Null unless every value is there and within its limits: half a set was never tried together. Values that
     * came later than 1.0 may be missing, as in a list made before them: then they are the built-in ones.
     *
     * @param  array<array-key, mixed>  $data  As from toArray().
     */
    public static function fromArray(array $data): ?self
    {
        $points = $data['points'] ?? null;
        $tools = $data['tool_agents'] ?? [];
        if (! is_array($points) || ! is_array($tools)) {
            return null;
        }
        try {
            $clean = [];
            foreach (array_keys(self::POINTS) as $type) {
                $clean[$type] = self::within('points', $points[$type] ?? ($type === 'agent_mix' ? self::POINTS[$type] : null));
            }
            $number = static fn (string $key): int => self::within($key, $data[$key] ?? null);

            $later = static fn (string $key, int $default): int => self::within($key, $data[$key] ?? $default);
            $builtIn = new Thresholds;

            return new self(
                $clean,
                $number('threshold'),
                $number('pages_without_script'),
                $number('pointer_jumps'),
                new Thresholds($number('burst_requests'), $number('burst_window_s'), $number('breadth_paths'), $number('breadth_window_s'), $number('asset_requests'), $number('asset_window_s'), $later('tool_requests', $builtIn->toolRequests), $later('tool_kinds', $builtIn->toolKinds)),
                array_slice(array_values(array_filter($tools, self::isUsableTool(...))), 0, self::MAX_TOOLS),
                $later('listed_points', self::LISTED_POINTS),
                $later('idle_pages', self::IDLE_PAGES),
            );
        } catch (InvalidArgumentException) {
            return null;
        }
    }

    /** @return array{points: array<string, int>, threshold: int, pages_without_script: int, pointer_jumps: int, burst_requests: int, burst_window_s: int, breadth_paths: int, breadth_window_s: int, asset_requests: int, asset_window_s: int, tool_requests: int, tool_kinds: int, listed_points: int, idle_pages: int, tool_agents: list<string>} */
    public function toArray(): array
    {
        return [
            'points' => $this->points,
            'threshold' => $this->threshold,
            'pages_without_script' => $this->pagesWithoutScript,
            'pointer_jumps' => $this->pointerJumps,
            'burst_requests' => $this->thresholds->burstRequests,
            'burst_window_s' => $this->thresholds->burstWindowSeconds,
            'breadth_paths' => $this->thresholds->breadthPaths,
            'breadth_window_s' => $this->thresholds->breadthWindowSeconds,
            'asset_requests' => $this->thresholds->assetRequests,
            'asset_window_s' => $this->thresholds->assetWindowSeconds,
            'tool_requests' => $this->thresholds->toolRequests,
            'tool_kinds' => $this->thresholds->toolKinds,
            'listed_points' => $this->listedPoints,
            'idle_pages' => $this->idlePages,
            'tool_agents' => $this->toolAgents,
        ];
    }

    /** Lower case, and not part of every browser's user agent. */
    public static function isUsableTool(mixed $name): bool
    {
        return is_string($name) && preg_match('~^[a-z0-9][a-z0-9 ._/-]{3,39}$~', $name) === 1
            && preg_match('~'.preg_quote($name, '~').'~i', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) (Windows NT 10.0; Win64; x64) (X11; Linux x86_64; rv:140.0) (iPhone; CPU iPhone OS 18_0 like Mac OS X) (iPad; CPU OS 18_0) (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Gecko/20100101 Firefox/140.0 Version/18.0 Chrome/140.0.0.0 Mobile/15E148 Safari/537.36 Edg/140.0 OPR/120.0 CriOS/140 FxiOS/140 SamsungBrowser/28.0') !== 1;
    }

    private static function within(string $key, mixed $value): int
    {
        [$min, $max] = self::LIMITS[$key];
        if (! is_int($value) || $value < $min || $value > $max) {
            throw new InvalidArgumentException("{$key} must be from {$min} to {$max}.");
        }

        return $value;
    }
}
