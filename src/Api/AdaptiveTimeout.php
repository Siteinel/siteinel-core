<?php

declare(strict_types=1);

namespace Siteinel\Core\Api;

use Siteinel\Core\State\StateStore;

/**
 * Visitor-time timeout: 2s + 4 x median RTT, capped at 5s; 2s with no samples (API.md, Failure policy).
 */
final class AdaptiveTimeout
{
    public const BASE_MS = 2000;

    public const MULTIPLIER = 4;

    public const CAP_MS = 5000;

    public const SAMPLES = 20;

    private const KEY = 'siteinel.rtt_samples';

    public function __construct(private StateStore $state) {}

    public function record(int $rttMs): void
    {
        /** @var list<int> $samples */
        $samples = (array) $this->state->get(self::KEY, []);
        $samples[] = max(0, $rttMs);
        $this->state->set(self::KEY, array_slice($samples, -self::SAMPLES));
    }

    public function medianRttMs(): ?int
    {
        /** @var list<int> $samples */
        $samples = (array) $this->state->get(self::KEY, []);
        if ($samples === []) {
            return null;
        }
        sort($samples);
        $n = count($samples);
        $mid = intdiv($n, 2);

        return $n % 2 === 1 ? $samples[$mid] : intdiv($samples[$mid - 1] + $samples[$mid], 2);
    }

    public function visitorTimeoutMs(): int
    {
        $median = $this->medianRttMs();

        return $median === null ? self::BASE_MS : min(self::CAP_MS, self::BASE_MS + self::MULTIPLIER * $median);
    }
}
