<?php

use Siteinel\Core\Behavior\BrowsingMonitor;
use Siteinel\Core\Behavior\Event;
use Siteinel\Core\Behavior\EventBuffer;
use Siteinel\Core\Behavior\EventType;
use Siteinel\Core\Behavior\InMemoryCounterStore;
use Siteinel\Core\Behavior\Thresholds;
use Siteinel\Core\State\InMemoryStateStore;

it('keeps only allowed fields: path without query, numeric meta, truncated UA', function () {
    $event = Event::make(EventType::PageView, '203.0.113.7', str_repeat('a', 900), '/pricing?email=me@x.com#top', 1_765_000_000, ['rate_per_min' => 30, 'cookie' => 'secret', 'form' => ['a']]);

    expect($event->toArray())->toBe([
        'type' => 'page_view',
        'ip' => '203.0.113.7',
        'user_agent' => str_repeat('a', 512),
        'path' => '/pricing',
        'at' => gmdate('Y-m-d\TH:i:s\Z', 1_765_000_000),
        'meta' => ['rate_per_min' => 30],
    ])->and(Event::make(EventType::PageView, 'bad', '', '/', 0))->toBeNull();
});

it('round-trips events through arrays', function () {
    $event = Event::make(EventType::ChallengeFail, '2001:db8::1', 'ua', '/x', 1_765_000_000);

    expect(Event::fromArray($event->toArray()))->toEqual($event)
        ->and(Event::fromArray(['type' => 'nope', 'ip' => '1.1.1.1', 'at' => 'now']))->toBeNull();
});

it('fires a burst signal once when the threshold is crossed', function () {
    $monitor = new BrowsingMonitor(new InMemoryCounterStore, new Thresholds(burstRequests: 5, burstWindowSeconds: 10));
    $signals = [];
    foreach (range(1, 8) as $i) {
        $signals = array_merge($signals, $monitor->observe('203.0.113.7', 'Mozilla/5.0', '/same', false, 1000 + intdiv($i, 4)));
    }

    expect($signals)->toHaveCount(1)->and($signals[0]->type)->toBe(EventType::PathBurst)->and($signals[0]->meta['count'])->toBe(5);
});

it('detects path breadth and asset scraping', function () {
    $monitor = new BrowsingMonitor(new InMemoryCounterStore, new Thresholds(burstRequests: 1000, breadthPaths: 3, assetRequests: 2));
    $types = [];
    foreach (['/a.png', '/b.png', '/c.png'] as $i => $path) {
        foreach ($monitor->observe('203.0.113.7', 'Mozilla/5.0', $path, true, 1000 + $i) as $signal) {
            $types[] = $signal->type;
        }
    }

    expect($types)->toBe([EventType::AssetScrape, EventType::PathBurst]);
});

it('flags tool and empty user agents once per hour', function () {
    $monitor = new BrowsingMonitor(new InMemoryCounterStore);

    expect($monitor->observe('203.0.113.7', 'python-requests/2.31', '/', false, 1000))->toHaveCount(1)
        ->and($monitor->observe('203.0.113.7', 'python-requests/2.31', '/', false, 1001))->toHaveCount(0)
        ->and(BrowsingMonitor::isAnomalousAgent(''))->toBeTrue()
        ->and(BrowsingMonitor::isAnomalousAgent('Mozilla/5.0 (Macintosh) Safari/605'))->toBeFalse();
});

it('never reports verified search engines', function () {
    $monitor = new BrowsingMonitor(new InMemoryCounterStore, new Thresholds(burstRequests: 1));

    expect($monitor->observe('66.249.66.1', '', '/', true, 1000, verifiedSearchEngine: true))->toBe([]);
});

it('marks which signals justify an escalation check', function () {
    expect(EventType::PathBurst->isSuspicious())->toBeTrue()
        ->and(EventType::AiAgent->isSuspicious())->toBeTrue()
        ->and(EventType::ListBlock->isSuspicious())->toBeFalse() // Else a listed address would stay listed because we refuse it.
        ->and(EventType::PageView->isSuspicious())->toBeFalse()
        ->and(EventType::ChallengePass->isSuspicious())->toBeFalse();
});

it('buffers with a hard cap, flushes on size or interval, and restores failed batches', function () {
    $buffer = new EventBuffer(new InMemoryStateStore, flushIntervalSeconds: 60, maxEvents: 3);
    $make = fn (int $i) => Event::make(EventType::PageView, '203.0.113.7', 'ua', "/{$i}", 1000 + $i);

    expect($buffer->shouldFlush(1000))->toBeFalse();
    $buffer->add($make(1));
    expect($buffer->shouldFlush(1000))->toBeTrue();

    $batch = $buffer->drain(1000);
    expect($batch)->toHaveCount(1)->and($buffer->shouldFlush(1010))->toBeFalse();

    foreach (range(2, 6) as $i) {
        $buffer->add($make($i));
    }
    expect($buffer->count())->toBe(3)->and($buffer->shouldFlush(1010))->toBeTrue();

    $failed = $buffer->drain(1010);
    $buffer->add($make(7));
    $buffer->restore($failed);
    expect(array_column($buffer->drain(1020), 'path'))->toBe(['/5', '/6', '/7']);
});

it('uses a daily interval for free accounts', function () {
    expect(EventBuffer::intervalFor(true))->toBe(86400)->and(EventBuffer::intervalFor(false))->toBe(60);
});

it('does not refire a burst every time the rolling count re-crosses the threshold', function () {
    $monitor = new BrowsingMonitor(new InMemoryCounterStore, new Thresholds(burstRequests: 5, burstWindowSeconds: 10));
    $signals = [];
    // One request every 2s holds the rolling 10s count at exactly 5 on every hit from t=1008.
    for ($t = 1000; $t < 1040; $t += 2) {
        $signals = array_merge($signals, $monitor->observe('203.0.113.7', 'Mozilla/5.0', '/same', false, $t));
    }

    // At most once per 10s window (1000s, 1010s, 1020s, 1030s), not on all 16 hits.
    expect($signals)->toHaveCount(4);
});

it('flags a tool user agent again each hour under continuous traffic', function () {
    $monitor = new BrowsingMonitor(new InMemoryCounterStore, new Thresholds(burstRequests: 1_000_000));
    $count = 0;
    for ($t = 3600; $t < 3600 * 3; $t += 60) {
        $count += count($monitor->observe('203.0.113.7', 'curl/8.0', '/', false, $t));
    }

    expect($count)->toBe(2);
});

it('keeps events JSON-encodable: no non-finite meta, no invalid UTF-8', function () {
    $event = Event::make(EventType::PageView, '203.0.113.7', "Bad\xC3\x28UA", "/p\xFFath", 1_765_000_000, ['ok' => 1.5, 'nan' => NAN, 'inf' => INF]);

    expect($event->meta)->toBe(['ok' => 1.5])
        ->and(json_encode($event->toArray()))->not->toBeFalse()
        ->and(mb_check_encoding($event->userAgent, 'UTF-8'))->toBeTrue()
        ->and(mb_check_encoding($event->path, 'UTF-8'))->toBeTrue();
});
