<?php

declare(strict_types=1);

namespace Siteinel\Core\Api;

use Siteinel\Core\Clock\Clock;
use Siteinel\Core\State\StateStore;

/**
 * Bounded local log of failed App calls: one aggregated row per endpoint + error type.
 * Sent to POST /api/v1/client/failures on the first successful call after failures.
 */
final class FailureLog
{
    public const MAX_ROWS = 50;

    private const KEY = 'siteinel.failure_log';

    private const STREAK_KEY = 'siteinel.failure_streak';

    public function __construct(private StateStore $state, private Clock $clock) {}

    public function record(string $endpoint, FailureType $type, ?int $httpStatus, int $timeoutMs, ?int $medianRttMs): void
    {
        $rows = $this->rows();
        $key = $endpoint.'|'.$type->value;
        $now = gmdate('Y-m-d\TH:i:s\Z', $this->clock->now());

        if (isset($rows[$key])) {
            $rows[$key]['count']++;
            $rows[$key]['last_failed_at'] = $now;
            $rows[$key]['http_status'] = $httpStatus;
            $rows[$key]['timeout_ms_used'] = $timeoutMs;
            $rows[$key]['median_rtt_ms'] = $medianRttMs;
        } elseif (count($rows) < self::MAX_ROWS) {
            $rows[$key] = [
                'endpoint' => $endpoint,
                'error_type' => $type->value,
                'http_status' => $httpStatus,
                'count' => 1,
                'first_failed_at' => $now,
                'last_failed_at' => $now,
                'timeout_ms_used' => $timeoutMs,
                'median_rtt_ms' => $medianRttMs,
            ];
        }

        $this->state->set(self::KEY, $rows);
        $this->state->set(self::STREAK_KEY, $this->consecutiveFailures() + 1);
    }

    public function recordSuccess(): void
    {
        $this->state->set(self::STREAK_KEY, 0);
    }

    public function consecutiveFailures(): int
    {
        $streak = $this->state->get(self::STREAK_KEY, 0);

        return is_int($streak) ? $streak : 0;
    }

    public function hasPending(): bool
    {
        return $this->rows() !== [];
    }

    /** @return list<array<string, mixed>> */
    public function pending(): array
    {
        return array_values($this->rows());
    }

    public function clear(): void
    {
        $this->state->forget(self::KEY);
    }

    /** @return array<string, array{endpoint: string, error_type: string, http_status: int|null, count: int, first_failed_at: string, last_failed_at: string, timeout_ms_used: int, median_rtt_ms: int|null}> */
    private function rows(): array
    {
        $rows = $this->state->get(self::KEY, []);

        /** @var array<string, array{endpoint: string, error_type: string, http_status: int|null, count: int, first_failed_at: string, last_failed_at: string, timeout_ms_used: int, median_rtt_ms: int|null}> */
        return is_array($rows) ? $rows : [];
    }
}
