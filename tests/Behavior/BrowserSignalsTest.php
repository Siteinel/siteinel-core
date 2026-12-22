<?php

use Siteinel\Core\Behavior\BrowserSignals;
use Siteinel\Core\Behavior\Detection;
use Siteinel\Core\Behavior\Event;
use Siteinel\Core\Behavior\EventType;
use Siteinel\Core\Behavior\InMemoryCounterStore;
use Siteinel\Core\Behavior\Suspicion;

const CHROME_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36';

const FIREFOX_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:145.0) Gecko/20100101 Firefox/145.0';

function pageView(array $extra = [], string $uri = '/pricing/'): array
{
    return $extra + ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => $uri, 'HTTPS' => 'on', 'HTTP_USER_AGENT' => CHROME_UA, 'HTTP_ACCEPT_LANGUAGE' => 'en-US,en;q=0.9', 'HTTP_SEC_FETCH_MODE' => 'navigate', 'HTTP_SEC_FETCH_DEST' => 'document'];
}

beforeEach(function () {
    $this->signals = new BrowserSignals(new InMemoryCounterStore);
});

it('tells visitors that claim to be a browser from honest bots and tools', function (string $ua, bool $browser) {
    expect(BrowserSignals::claimsBrowser($ua))->toBe($browser);
})->with([
    [CHROME_UA, true], [FIREFOX_UA, true],
    ['Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)', false],
    ['Mozilla/5.0 (Linux; Android 6.0.1) AppleWebKit/537.36 Chrome/143.0.0.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', false],
    ['Stripe/1.0 (+https://stripe.com/docs/webhooks)', false], ['curl/8.7.1', false], ['', false],
]);

it('notices a browser that does not send browser headers', function (array $server, bool $mismatch) {
    expect(BrowserSignals::headersMismatch($server))->toBe($mismatch);
})->with([
    'real Chrome' => [pageView(), false],
    'Chrome without a language' => [pageView(['HTTP_ACCEPT_LANGUAGE' => '']), true],
    'Chrome without fetch headers on https' => [array_diff_key(pageView(), ['HTTP_SEC_FETCH_MODE' => 1]), true],
    'Chrome without fetch headers on http' => [['HTTPS' => 'off'] + array_diff_key(pageView(), ['HTTP_SEC_FETCH_MODE' => 1]), false],
    'Firefox without fetch headers' => [array_diff_key(pageView(['HTTP_USER_AGENT' => FIREFOX_UA]), ['HTTP_SEC_FETCH_MODE' => 1]), false],
    'an honest tool' => [['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/', 'HTTP_USER_AGENT' => 'curl/8.7.1'], false],
    'an image' => [pageView(['HTTP_ACCEPT_LANGUAGE' => ''], '/logo.png'), false],
    'a REST call' => [pageView(['HTTP_ACCEPT_LANGUAGE' => ''], '/wp-json/wp/v2/posts'), false],
    'a feed' => [pageView(['HTTP_ACCEPT_LANGUAGE' => ''], '/blog/feed/'), false],
    'a form post' => [pageView(['HTTP_ACCEPT_LANGUAGE' => '', 'REQUEST_METHOD' => 'POST']), false],
]);

it('reports a browser that reads pages without running the script, once', function () {
    $fired = [];
    for ($i = 1; $i <= 12; $i++) {
        array_push($fired, ...$this->signals->observe('203.0.113.9', pageView([], '/p'.$i), 1000 + $i, true));
    }

    expect($fired)->toHaveCount(1)->and($fired[0]->type)->toBe(EventType::NoScript)->and($fired[0]->meta['count'])->toBe(Detection::PAGES_WITHOUT_SCRIPT);
});

it('is quiet when the script ran, or when pages carry no script', function (bool $ran, bool $scriptOnPage) {
    if ($ran) {
        $this->signals->report('203.0.113.9', CHROME_UA, '/', ['webdriver' => '0'], 1000);
    }
    $fired = [];
    for ($i = 1; $i <= 12; $i++) {
        array_push($fired, ...$this->signals->observe('203.0.113.9', pageView([], '/p'.$i), 1000 + $i, $scriptOnPage));
    }

    expect($fired)->toBe([]);
})->with([[true, true], [false, false]]);

it('reports a browser driven by software and ignores everything else in the report', function (array $report, bool $driven) {
    expect($this->signals->report('203.0.113.9', CHROME_UA, '/p?token=x', $report, 1000)?->type)->toBe($driven ? EventType::Automation : null);
})->with([
    [['webdriver' => '1'], true], [['globals' => '2'], true], [['headless' => 1], true], [['jumps' => '2'], true],
    [['jumps' => '1'], false], [['webdriver' => '0', 'jumps' => '0'], false], [['webdriver' => 'yes'], false],
    [['webdriver' => ['1']], false], [['webdriver' => '-1'], false], [['name' => 'Ada'], false], [[], false],
]);

it('keeps only known, bounded numbers and no query string', function () {
    $event = $this->signals->report('203.0.113.9', CHROME_UA, '/p?token=x', ['webdriver' => '99', 'jumps' => '999999', 'email' => '5'], 1000);

    expect($event?->meta)->toBe(['webdriver' => 1, 'jumps' => 1000])->and($event?->path)->toBe('/p')
        ->and($this->signals->report('203.0.113.9', CHROME_UA, '/', ['webdriver' => '1'], 1001))->toBeNull();
});

it('adds up different signals, never the same one twice', function (array $types, bool $reached) {
    $suspicion = new Suspicion(new InMemoryCounterStore);
    $result = false;
    foreach ($types as $i => $type) {
        $result = $suspicion->add('203.0.113.9', [Event::make($type, '203.0.113.9', '', '/', 1000 + $i)], 1000 + $i);
    }

    expect($result)->toBe($reached);
})->with([
    'automation alone' => [[EventType::Automation], true],
    'a decoy alone' => [[EventType::HoneypotHit], true],
    'a burst again and again' => [[EventType::PathBurst, EventType::PathBurst, EventType::PathBurst], false],
    'missing headers and no script' => [[EventType::HeaderMismatch, EventType::NoScript], true],
    'a tool in a burst' => [[EventType::UaAnomaly, EventType::PathBurst], true],
    'a blocked script alone' => [[EventType::NoScript], false],
    'a tool name alone' => [[EventType::UaAnomaly], false],
    'a failed captcha' => [[EventType::ChallengeFail], false],
]);

it('forgets signals after the window', function () {
    $suspicion = new Suspicion(new InMemoryCounterStore);
    $suspicion->add('203.0.113.9', [Event::make(EventType::HeaderMismatch, '203.0.113.9', '', '/', 1000)], 1000);

    expect($suspicion->add('203.0.113.9', [Event::make(EventType::NoScript, '203.0.113.9', '', '/', 9000)], 9000))->toBeFalse()
        ->and($suspicion->add('203.0.113.9', [], 9001))->toBeFalse();
});

it('knows one faint sign from a real suspicion', function (array $types, bool $faint) {
    expect(Suspicion::isFaint($types))->toBe($faint);
})->with([
    [['ua_anomaly', 'ua_anomaly'], true], [['no_script'], true],
    [['ua_anomaly', 'no_script'], false], [['path_burst'], false], [['challenge_fail'], false], [['something_new'], false], [[], false],
]);

it('tells what a page made the browser do from what the visitor did', function (array $headers, bool $loaded, bool $led) {
    $server = array_combine(array_map(fn (string $name) => 'HTTP_SEC_FETCH_'.$name, array_keys($headers)), $headers);

    expect(BrowserSignals::isLoadedByPage($server))->toBe($loaded)
        ->and(BrowserSignals::isLedByPage($server))->toBe($led);
})->with([
    'no headers' => [[], false, false],
    'address typed' => [['SITE' => 'none', 'DEST' => 'document'], false, false],
    'link on this site' => [['SITE' => 'same-origin', 'DEST' => 'document'], false, true],
    'link on another site' => [['SITE' => 'cross-site', 'DEST' => 'document'], false, true],
    'image on this site' => [['SITE' => 'same-origin', 'DEST' => 'image'], true, true],
    'image on another site' => [['SITE' => 'cross-site', 'DEST' => 'image'], true, true],
    'script on this site' => [['SITE' => 'same-origin', 'DEST' => 'empty'], false, false],
    'script on another site' => [['SITE' => 'cross-site', 'DEST' => 'empty'], true, true],
]);
