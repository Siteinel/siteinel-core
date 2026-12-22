<?php

use Siteinel\Core\Behavior\BrowserSignals;
use Siteinel\Core\Behavior\BrowsingMonitor;
use Siteinel\Core\Behavior\Detection;
use Siteinel\Core\Behavior\EventType;
use Siteinel\Core\Behavior\InMemoryCounterStore;
use Siteinel\Core\Behavior\Suspicion;

/** Requests as [user agent, seconds after the one before]. Returns the request that made it a likely bot, or null. */
function caughtAfter(array $requests, bool $watched = false): ?int
{
    $counters = new InMemoryCounterStore;
    $monitor = new BrowsingMonitor($counters);
    $suspicion = new Suspicion($counters);
    $now = 1_800_000_000;
    foreach ($requests as $i => [$agent, $pause]) {
        $now += $pause;
        $events = $monitor->observe('203.0.113.9', $agent, '/page', false, $now);
        if ($events !== [] && $suspicion->add('203.0.113.9', $events, $now, $watched)) {
            return $i + 1;
        }
    }

    return null;
}

const FIREFOX = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0';

it('catches a tool that goes fast, long before a browser at the same speed', function () {
    expect(caughtAfter(array_fill(0, 60, ['Go-http-client/2.0', 1])))->toBe(20)
        ->and(caughtAfter(array_fill(0, 60, [FIREFOX, 1])))->toBeNull();
});

it('leaves a tool alone that takes its time', function () {
    expect(caughtAfter(array_fill(0, 200, ['Go-http-client/2.0', 60])))->toBeNull();
});

it('counts the tools of an address together, whatever their names', function () {
    $two = array_map(fn (int $i): array => [$i % 2 ? 'curl/8.1' : 'Go-http-client/2.0', 2], range(1, 40));
    expect(caughtAfter($two))->toBe(20)
        ->and(caughtAfter([['Go-http-client/2.0', 300], ['curl/8.1', 300], ['python-requests/2.31', 300]]))->toBe(3)
        ->and(caughtAfter([['Go-http-client/1.1', 300], ['Go-http-client/2.0', 300], ['go-http-client', 300]]))->toBeNull();
});

it('needs less from an address that the list says to watch, but never the list alone', function () {
    $fast = array_map(fn (int $i): array => [FIREFOX, 0], range(1, 40));
    expect(caughtAfter($fast))->toBeNull()->and(caughtAfter($fast, watched: true))->toBe(30)
        ->and(caughtAfter([['curl/8.1', 5]], watched: true))->toBeNull()
        ->and((new Suspicion(new InMemoryCounterStore))->add('203.0.113.9', [], 1, true))->toBeFalse();
});

it('takes values from a list that was made before the linked limits', function () {
    $old = (new Detection)->toArray();
    unset($old['tool_requests'], $old['tool_kinds'], $old['listed_points'], $old['idle_pages'], $old['points']['agent_mix']);
    expect(Detection::fromArray($old))->toEqual(new Detection)
        ->and(Detection::fromArray(['tool_requests' => 1] + $old))->toBeNull();
    unset($old['threshold']);
    expect(Detection::fromArray($old))->toBeNull()->and(EventType::AgentMix->isSuspicious())->toBeTrue();
});

it('takes many pages without a touch for software', function () {
    $signals = new BrowserSignals(new InMemoryCounterStore);
    expect($signals->report('203.0.113.9', FIREFOX, '/', ['idle' => '7'], 1_800_000_000))->toBeNull()
        ->and($signals->report('203.0.113.9', FIREFOX, '/', ['idle' => '8'], 1_800_000_001)?->type)->toBe(EventType::Automation);
});
