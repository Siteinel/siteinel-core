<?php

declare(strict_types=1);

namespace Siteinel\Core\Behavior;

/**
 * Adds up the different signals one address raised within an hour. Each kind counts once, so a weak
 * signal repeated all day never adds up to a challenge; several kinds together, or one strong one, do.
 * An address that the list says to watch needs less: user agent, address and behavior are judged together.
 */
final class Suspicion
{
    public const WINDOW = 3600;

    public function __construct(private CounterStore $counters, private Detection $detection = new Detection) {}

    /**
     * One faint sign and nothing else, such as a tool's honest name or a blocked script: worth asking the
     * App about, but no reason for a captcha when the App does not answer.
     *
     * @param  list<string>  $types  Event types seen for one address.
     */
    public static function isFaint(array $types, Detection $detection = new Detection): bool
    {
        $types = array_values(array_unique($types));

        $points = count($types) === 1 ? $detection->pointsFor($types[0]) : 0;

        return $points > 0 && $points * 3 <= $detection->threshold; // A third of what it takes, or less.
    }

    /**
     * @param  list<Event>  $events  New signals for this address.
     * @param  bool  $watched  The list has this address, but not surely enough for a challenge by itself.
     * @return bool True when they make it a likely bot.
     */
    public function add(string $ip, array $events, int $now, bool $watched = false): bool
    {
        $total = 0;
        foreach ($events as $event) {
            for ($point = $this->detection->pointsFor($event->type->value); $point > 0; $point--) {
                $total = $this->counters->distinct($ip, 'suspicion', $event->type->value.':'.$point, self::WINDOW, $now);
            }
        }

        return $total > 0 && $total + ($watched ? $this->detection->listedPoints : 0) >= $this->detection->threshold;
    }
}
