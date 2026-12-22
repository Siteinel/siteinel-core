<?php

declare(strict_types=1);

namespace Siteinel\Core\Api;

/**
 * Background calls: retry hourly; after 6 consecutive failures, once a day until one succeeds.
 */
final class RetrySchedule
{
    public const HOURLY = 3600;

    public const DAILY = 86400;

    public const FAILURES_BEFORE_DAILY = 6;

    public static function delayAfter(int $consecutiveFailures): int
    {
        return $consecutiveFailures >= self::FAILURES_BEFORE_DAILY ? self::DAILY : self::HOURLY;
    }

    public static function nextAttemptAt(int $lastAttemptAt, int $consecutiveFailures): int
    {
        return $lastAttemptAt + self::delayAfter($consecutiveFailures);
    }
}
