<?php

declare(strict_types=1);

namespace Siteinel\Core\Behavior;

use Siteinel\Core\State\StateStore;

/**
 * Bounded buffer persisted in StateStore (PHP requests are short-lived). Oldest events drop first.
 * Flush when it reaches the batch size or the flush interval has passed.
 */
final class EventBuffer
{
    public const MAX_EVENTS = 500;

    private const KEY = 'siteinel.behavior_buffer';

    private const LAST_FLUSH_KEY = 'siteinel.behavior_last_flush';

    public function __construct(
        private StateStore $state,
        private int $flushIntervalSeconds,
        private int $maxEvents = self::MAX_EVENTS,
    ) {}

    /** Paid plans flush every minute; free accounts once a day. */
    public static function intervalFor(bool $dailyBatch): int
    {
        return $dailyBatch ? 86400 : 60;
    }

    public function add(Event $event): void
    {
        $events = $this->raw();
        $events[] = $event->toArray();
        if (count($events) > $this->maxEvents) {
            $events = array_slice($events, -$this->maxEvents);
        }
        $this->state->set(self::KEY, $events);
    }

    public function count(): int
    {
        return count($this->raw());
    }

    public function shouldFlush(int $now): bool
    {
        if ($this->count() === 0) {
            return false;
        }
        $last = $this->state->get(self::LAST_FLUSH_KEY);

        return $this->count() >= $this->maxEvents || ! is_int($last) || $now - $last >= $this->flushIntervalSeconds;
    }

    /**
     * Take everything for sending. Call restore() if the send fails.
     *
     * @return list<array<string, mixed>>
     */
    public function drain(int $now): array
    {
        $events = $this->raw();
        $this->state->forget(self::KEY);
        $this->state->set(self::LAST_FLUSH_KEY, $now);

        return $events;
    }

    /** @param  list<array<string, mixed>>  $events  Put back a failed batch ahead of newer events. */
    public function restore(array $events): void
    {
        $merged = array_merge($events, $this->raw());
        $this->state->set(self::KEY, array_slice($merged, -$this->maxEvents));
    }

    /** @return list<array<string, mixed>> */
    private function raw(): array
    {
        $events = $this->state->get(self::KEY, []);

        /** @var list<array<string, mixed>> */
        return is_array($events) ? array_values($events) : [];
    }
}
