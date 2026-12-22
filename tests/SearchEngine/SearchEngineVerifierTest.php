<?php

use Siteinel\Core\Clock\FixedClock;
use Siteinel\Core\Ip\Cidr;
use Siteinel\Core\IpList\AllowEntry;
use Siteinel\Core\IpList\IpList;
use Siteinel\Core\IpList\Policy;
use Siteinel\Core\SearchEngine\DnsResolver;
use Siteinel\Core\SearchEngine\InMemoryVerificationCache;
use Siteinel\Core\SearchEngine\SearchEngines;
use Siteinel\Core\SearchEngine\SearchEngineVerifier;

function fakeDns(array $ptr, array $a): DnsResolver
{
    return new class($ptr, $a) implements DnsResolver
    {
        public int $calls = 0;

        public function __construct(private array $ptr, private array $a) {}

        public function reverse(string $ip): ?string
        {
            $this->calls++;

            return $this->ptr[$ip] ?? null;
        }

        public function forward(string $host): array
        {
            return $this->a[$host] ?? [];
        }
    };
}

const GOOGLEBOT_UA = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';

beforeEach(function () {
    $this->list = new IpList(1, 'now', 'full', [], [new AllowEntry(Cidr::parse('66.249.64.0/19'), 'search_engine', 'google')], Policy::defaults());
});

it('verifies an IP in the signed search-engine allow list without DNS', function () {
    $check = (new SearchEngineVerifier)->check('66.249.66.1', 'anything', $this->list);

    expect($check->verified)->toBeTrue()->and($check->operator)->toBe('google')->and($check->method)->toBe('allow_list');
});

it('never trusts a search-engine user agent by itself', function () {
    $check = (new SearchEngineVerifier)->check('203.0.113.9', GOOGLEBOT_UA, $this->list);

    expect($check->verified)->toBeFalse()->and($check->operator)->toBe('google');
});

it('verifies by forward-confirmed reverse DNS and caches the result', function () {
    $dns = fakeDns(['192.0.2.10' => 'crawl-192-0-2-10.googlebot.com'], ['crawl-192-0-2-10.googlebot.com' => ['192.0.2.10']]);
    $verifier = new SearchEngineVerifier($dns, new InMemoryVerificationCache);

    expect($verifier->check('192.0.2.10', GOOGLEBOT_UA, null)->method)->toBe('reverse_dns')
        ->and($verifier->check('192.0.2.10', GOOGLEBOT_UA, null)->verified)->toBeTrue()
        ->and($dns->calls)->toBe(1);
});

it('rejects spoofed reverse DNS', function (array $ptr, array $a) {
    $verifier = new SearchEngineVerifier(fakeDns($ptr, $a), new InMemoryVerificationCache);

    expect($verifier->check('192.0.2.10', GOOGLEBOT_UA, null)->verified)->toBeFalse();
})->with([
    'no PTR' => [[], []],
    'wrong domain' => [['192.0.2.10' => 'googlebot.com.evil.example'], ['googlebot.com.evil.example' => ['192.0.2.10']]],
    'lookalike' => [['192.0.2.10' => 'crawl.notgooglebot.com'], ['crawl.notgooglebot.com' => ['192.0.2.10']]],
    'forward mismatch' => [['192.0.2.10' => 'crawl.googlebot.com'], ['crawl.googlebot.com' => ['192.0.2.99']]],
    'GCP VM' => [['192.0.2.10' => '10.2.0.192.bc.googleusercontent.com'], ['10.2.0.192.bc.googleusercontent.com' => ['192.0.2.10']]],
]);

it('recognizes the documented crawlers', function (string $ua, ?string $operator) {
    expect(SearchEngines::claimedOperator($ua))->toBe($operator);
})->with([
    [GOOGLEBOT_UA, 'google'],
    ['Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)', 'bing'],
    ['Mozilla/5.0 (Macintosh) Applebot/0.1', 'apple'],
    ['Mozilla/5.0 (compatible; YandexBot/3.0)', 'yandex'],
    ['Mozilla/5.0 (compatible; GPTBot/1.0)', null],
]);

it('expires cached results after their TTL', function () {
    $clock = new FixedClock(1_765_000_000);
    $cache = new InMemoryVerificationCache($clock);
    $cache->put('a', true, SearchEngineVerifier::POSITIVE_TTL);
    $cache->put('b', false, SearchEngineVerifier::NEGATIVE_TTL);

    expect($cache->get('a'))->toBeTrue()->and($cache->get('b'))->toBeFalse();

    $clock->advance(SearchEngineVerifier::NEGATIVE_TTL);
    expect($cache->get('a'))->toBeTrue()->and($cache->get('b'))->toBeNull();

    $clock->advance(SearchEngineVerifier::POSITIVE_TTL);
    expect($cache->get('a'))->toBeNull();
});
