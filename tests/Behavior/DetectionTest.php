<?php

use Siteinel\Core\Behavior\BrowsingMonitor;
use Siteinel\Core\Behavior\Detection;
use Siteinel\Core\Behavior\Event;
use Siteinel\Core\Behavior\EventType;
use Siteinel\Core\Behavior\InMemoryCounterStore;
use Siteinel\Core\Behavior\Suspicion;
use Siteinel\Core\Behavior\Thresholds;
use Siteinel\Core\IpList\Policy;

$event = fn (EventType $type): Event => Event::make($type, '203.0.113.9', 'UA', '/', 1000);

test('a policy carries the detection values and works without them', function () {
    $tuned = new Detection(['automation' => 5] + Detection::POINTS, 4, 8, 3, new Thresholds(burstRequests: 40), ['my-scraper']);
    $policy = Policy::fromArray(json_decode((string) json_encode((new Policy(7, 0.4, 0.7, 0.95, $tuned))->toArray()), true));
    expect($policy?->detection())->toEqual($tuned);

    $plain = Policy::fromArray(['version' => 1, 'cutoffs' => ['mid' => 0.4, 'high' => 0.7, 'confirmed' => 0.95]]);
    expect($plain?->detection)->toBeNull()->and($plain?->detection())->toEqual(new Detection)->and($plain?->toArray())->not->toHaveKey('detection');
});

test('values that are missing or out of their limits are not used, and the policy still is', function (array $change) {
    $detection = array_replace_recursive((new Detection)->toArray(), $change);
    $policy = Policy::fromArray(['version' => 3, 'cutoffs' => ['mid' => 0.4, 'high' => 0.7, 'confirmed' => 0.95], 'detection' => $detection]);
    expect($policy?->version)->toBe(3)->and($policy?->detection)->toBeNull();
})->with([
    'everybody gets a captcha' => [['threshold' => 1]],
    'text for a number' => [['burst_requests' => '30']],
    'a window of nothing' => [['burst_window_s' => 0]],
    'missing' => [['pointer_jumps' => null]],
    'points' => [['points' => ['no_script' => 99]]],
]);

test('points and threshold decide who is a likely bot', function () use ($event) {
    $strict = new Suspicion(new InMemoryCounterStore, new Detection(['header_mismatch' => 4] + Detection::POINTS, 4));
    expect($strict->add('203.0.113.9', [$event(EventType::HeaderMismatch)], 1000))->toBeTrue()
        ->and((new Suspicion(new InMemoryCounterStore))->add('203.0.113.9', [$event(EventType::HeaderMismatch)], 1000))->toBeFalse();

    $off = new Suspicion(new InMemoryCounterStore, new Detection(['automation' => 0] + Detection::POINTS));
    expect($off->add('203.0.113.9', [$event(EventType::Automation)], 1000))->toBeFalse();
});

test('one faint sign is a third of the threshold or less', function () {
    expect(Suspicion::isFaint(['no_script']))->toBeTrue()
        ->and(Suspicion::isFaint(['path_burst']))->toBeFalse()
        ->and(Suspicion::isFaint(['no_script', 'ua_anomaly']))->toBeFalse()
        ->and(Suspicion::isFaint(['path_burst'], new Detection(threshold: 6)))->toBeTrue()
        ->and(Suspicion::isFaint(['ai_agent']))->toBeFalse();
});

test('delivered tool names count, names that browsers have do not', function () {
    $detection = Detection::fromArray(['tool_agents' => ['my-scraper', 'chrome/', 'mozilla', 'KHTML', 'ab', 7, 'safari/537']] + (new Detection)->toArray());
    expect($detection?->toolAgents)->toBe(['my-scraper'])
        ->and(BrowsingMonitor::isAnomalousAgent('My-Scraper/2.0'))->toBeFalse()
        ->and(BrowsingMonitor::isAnomalousAgent('My-Scraper/2.0', $detection->toolAgents))->toBeTrue()
        ->and((new BrowsingMonitor(new InMemoryCounterStore, toolAgents: $detection->toolAgents))->observe('203.0.113.9', 'My-Scraper/2.0', '/', false, 1000))->toHaveCount(1);
});
