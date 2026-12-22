<?php

use Siteinel\Core\Decision\Action;
use Siteinel\Core\Decision\ChallengeSource;
use Siteinel\Core\Decision\Context;
use Siteinel\Core\Decision\DecisionEngine;
use Siteinel\Core\Decision\Plan;
use Siteinel\Core\Ip\Cidr;
use Siteinel\Core\IpList\AllowEntry;
use Siteinel\Core\IpList\BlockEntry;
use Siteinel\Core\IpList\IpList;
use Siteinel\Core\IpList\Policy;
use Siteinel\Core\IpList\SuspicionLevel;

beforeEach(function () {
    $this->list = new IpList(1, 'now', 'full', [
        new BlockEntry(Cidr::parse('10.0.0.1'), 0.2, 'behavior', false),
        new BlockEntry(Cidr::parse('10.0.0.2'), 0.5, 'behavior', false),
        new BlockEntry(Cidr::parse('10.0.0.3'), 0.8, 'ai_crawler', false),
        new BlockEntry(Cidr::parse('10.0.0.4'), 0.97, 'ai_crawler', true),
        new BlockEntry(Cidr::parse('10.0.0.5'), 0.97, 'ai_crawler', false),
        new BlockEntry(Cidr::parse('66.249.66.0/24'), 0.99, 'ai_crawler', true),
    ], [new AllowEntry(Cidr::parse('66.249.64.0/19'), 'search_engine', 'google')], Policy::defaults());
});

it('allows unlisted IPs and fails open on garbage', function () {
    $engine = new DecisionEngine(Plan::Scout);

    expect($engine->decide(new Context('8.8.8.8'), $this->list)->action)->toBe(Action::Allow)
        ->and($engine->decide(new Context('8.8.8.8'), null)->action)->toBe(Action::Allow)
        ->and($engine->decide(new Context('nope'), $this->list)->reason)->toBe('invalid_ip');
});

it('tracks low and mid suspicion without blocking', function (string $ip, SuspicionLevel $level) {
    $decision = (new DecisionEngine(Plan::Sentinel))->decide(new Context($ip), $this->list);

    expect($decision->action)->toBe(Action::Track)->and($decision->level)->toBe($level)->and($decision->isBlocking())->toBeFalse();
})->with([['10.0.0.1', SuspicionLevel::Low], ['10.0.0.2', SuspicionLevel::Mid]]);

it('challenges high suspicion with an App challenge on paid plans and L0 otherwise', function (Plan $plan, ChallengeSource $source, string $level) {
    $decision = (new DecisionEngine($plan))->decide(new Context('10.0.0.3'), $this->list);

    expect($decision->action)->toBe(Action::Challenge)->and($decision->challengeSource)->toBe($source)->and($decision->challengeLevel)->toBe($level);
})->with([
    [Plan::NoAccount, ChallengeSource::Local, 'l0'],
    [Plan::FreeAccount, ChallengeSource::Local, 'l0'],
    [Plan::Scout, ChallengeSource::App, 'medium'],
    [Plan::Sentinel, ChallengeSource::App, 'medium'],
]);

it('blocks confirmed IPs only when the site opts in, otherwise hard challenge', function () {
    $engine = new DecisionEngine(Plan::Guardian);

    expect($engine->decide(new Context('10.0.0.4', blockConfirmed: true), $this->list)->action)->toBe(Action::Block)
        ->and($engine->decide(new Context('10.0.0.4'), $this->list)->challengeLevel)->toBe('hard')
        ->and($engine->decide(new Context('10.0.0.5', blockConfirmed: true), $this->list)->action)->toBe(Action::Challenge);
});

it('lets verified search engines through even inside a listed range', function () {
    expect((new DecisionEngine(Plan::Scout))->decide(new Context('66.249.66.1', 'Googlebot'), $this->list)->reason)->toBe('search_engine');
});

it('honors a valid allow token before the block list', function () {
    expect((new DecisionEngine(Plan::Scout))->decide(new Context('10.0.0.3', hasValidAllowToken: true), $this->list)->reason)->toBe('allow_token');
});

it('shows L0 on the next request after an App timeout', function () {
    $decision = (new DecisionEngine(Plan::Guardian))->decide(new Context('8.8.4.4', pendingLocalChallenge: true), $this->list);

    expect($decision->action)->toBe(Action::Challenge)->and($decision->challengeSource)->toBe(ChallengeSource::Local)->and($decision->reason)->toBe('app_timeout_fallback');
});

it('monitors unlisted IPs for escalation only on Guardian and Sentinel', function (Plan $plan, bool $monitor) {
    expect((new DecisionEngine($plan))->decide(new Context('8.8.8.8'), $this->list)->monitor)->toBe($monitor);
})->with([[Plan::NoAccount, false], [Plan::FreeAccount, false], [Plan::Scout, false], [Plan::Guardian, true], [Plan::Sentinel, true]]);

it('exposes plan entitlements', function () {
    expect(Plan::NoAccount->canCallApi())->toBeFalse()
        ->and(Plan::FreeAccount->reportsBehavior())->toBeTrue()
        ->and(Plan::FreeAccount->batchesReportsDaily())->toBeTrue()
        ->and(Plan::Scout->batchesReportsDaily())->toBeFalse()
        ->and(Plan::Scout->hasEscalation())->toBeFalse();
});

it('blocks a known AI user agent on a disallowed URL before looking at the IP', function (string $ip, bool $token) {
    $context = new Context($ip, 'GPTBot/1.2', hasValidAllowToken: $token, requestUri: '/members/a', aiDisallowedPaths: ['/members/']);
    $decision = (new DecisionEngine(Plan::NoAccount))->decide($context, $this->list);

    expect($decision->action)->toBe(Action::Block)->and($decision->reason)->toBe('ai_user_agent');
})->with([
    'unlisted IP' => ['8.8.8.8', false],
    'search-engine range' => ['66.249.66.1', false],
    'invalid IP' => ['nope', false],
    'passed a challenge' => ['8.8.8.8', true],
]);

it('sends an AI user agent on to the IP checks when the URL is not disallowed', function (string $ip, array $paths, string $reason) {
    $context = new Context($ip, 'GPTBot/1.2', requestUri: '/blog/a', aiDisallowedPaths: $paths);

    expect((new DecisionEngine(Plan::Scout))->decide($context, $this->list)->reason)->toBe($reason);
})->with([
    ['8.8.8.8', ['/members/'], 'not_listed'],
    ['10.0.0.3', ['/members/'], 'listed_high'],
    ['8.8.8.8', [], 'not_listed'],
]);

it('does not block other visitors on URLs disallowed for AI', function (string $userAgent) {
    $context = new Context('8.8.8.8', $userAgent, requestUri: '/members/a', aiDisallowedPaths: ['/']);

    expect((new DecisionEngine(Plan::Scout))->decide($context, $this->list)->action)->toBe(Action::Allow);
})->with(['', 'Mozilla/5.0 Firefox/145.0', 'Googlebot/2.1']);

it('judges a request by every URL its content has', function () {
    $access = fn (array $aliases): ?bool => DecisionEngine::aiAccess(new Context('8.8.8.8', requestUri: '/blog/', aiDisallowedPaths: ['/wp-json/'], aiAllowedPaths: ['/blog/'], aliases: $aliases));

    expect($access([]))->toBeTrue()
        ->and($access(['/blog/2']))->toBeTrue()
        ->and($access(['/elsewhere']))->toBeNull()
        ->and($access(['/elsewhere', '/wp-json/wp/v2/posts']))->toBeFalse();
});

it('opens nothing else through robots.txt', function (string $uri, string $method) {
    $ai = new Context('8.8.8.8', 'GPTBot/1.2', requestUri: $uri, aiDisallowedPaths: ['/'], requestMethod: $method);
    $listed = new Context('8.8.8.8', 'Mozilla/5.0', requestUri: $uri, aiDisallowedPaths: ['/'], requestMethod: $method);
    $entry = BlockEntry::fromArray(['cidr' => '8.8.8.0/24', 'confidence' => 0.99, 'category' => 'ai_crawler', 'confirmed' => true]);
    $list = new IpList(1, '2026-12-17T00:00:00Z', 'full', [$entry], [], Policy::defaults());

    expect((new DecisionEngine(Plan::NoAccount))->decide($ai, null)->action)->toBe(Action::Block)
        ->and((new DecisionEngine(Plan::NoAccount))->decide($listed, $list)->action)->toBe(Action::Challenge);
})->with([
    ['/robots.txt?rest_route=/wp/v2/posts', 'GET'],
    ['/robots.txt?', 'GET'],
    ['/robots.txt', 'POST'],
    ['/robots.txt/', 'GET'],
    ['/post/../robots.txt', 'GET'],
]);

it('keeps robots.txt readable for AI agents', function () {
    $context = new Context('8.8.8.8', 'GPTBot/1.2', requestUri: '/robots.txt', aiDisallowedPaths: ['/']);

    expect((new DecisionEngine(Plan::Scout))->decide($context, $this->list)->action)->toBe(Action::Allow);
});

it('lets the more specific of the allowed and closed rules win', function (string $uri, Action $action) {
    $context = new Context('8.8.8.8', 'GPTBot/1.2', requestUri: $uri, aiDisallowedPaths: ['/', '/blog/private/'], aiAllowedPaths: ['/blog/', '/api/v1/docs']);

    expect((new DecisionEngine(Plan::Scout))->decide($context, $this->list)->action)->toBe($action);
})->with([
    ['/pricing', Action::Block],
    ['/blog/post', Action::Allow],
    ['/blog/private/x', Action::Block],
    ['/blog/../pricing', Action::Block],
    ['/api/v1/docs', Action::Allow],
]);

it('treats the same rule in both lists as allowed', function () {
    $context = new Context('8.8.8.8', 'GPTBot/1.2', requestUri: '/blog/a', aiDisallowedPaths: ['/blog/'], aiAllowedPaths: ['/blog/']);

    expect((new DecisionEngine(Plan::Scout))->decide($context, $this->list)->action)->toBe(Action::Allow);
});

it('only tracks listed AI ranges on an allowed URL', function (string $ip) {
    $context = new Context($ip, 'GPTBot/1.2', blockConfirmed: true, requestUri: '/blog/a', aiDisallowedPaths: ['/'], aiAllowedPaths: ['/blog/']);
    $decision = (new DecisionEngine(Plan::Scout))->decide($context, $this->list);

    expect($decision->action)->toBe(Action::Track)->and($decision->reason)->toBe('ai_allowed_url');
})->with(['10.0.0.3', '10.0.0.4']);

it('does not let a claimed AI user agent past a behavior listing on an allowed URL', function () {
    $list = new IpList(1, 'now', 'full', [new BlockEntry(Cidr::parse('10.0.0.9'), 0.8, 'behavior', false)], [], Policy::defaults());
    $context = new Context('10.0.0.9', 'GPTBot/1.2', requestUri: '/blog/a', aiDisallowedPaths: ['/'], aiAllowedPaths: ['/blog/']);

    expect((new DecisionEngine(Plan::Scout))->decide($context, $list)->action)->toBe(Action::Challenge);
});

it('blocks AI agents named only in the delivered list', function () {
    $list = new IpList(1, 'now', 'full', [], [], Policy::defaults(), ['NewAiBot']);
    $context = new Context('8.8.8.8', 'NewAiBot/1.0', aiDisallowedPaths: ['/']);
    $engine = new DecisionEngine(Plan::Scout);

    expect($engine->decide($context, $list)->action)->toBe(Action::Block)
        ->and($engine->decide($context, null)->action)->toBe(Action::Allow);
});

it('refuses search engines by address and by name on every plan, only when the site asks for it', function (Plan $plan, bool $setting, Action $expected) {
    $list = new IpList(1, 'now', 'full', [], [new AllowEntry(Cidr::parse('66.249.64.0/19'), 'search_engine', 'google')], Policy::defaults(), [], ['Googlebot', 'DuckDuckBot']);
    $decide = fn (string $ip, string $ua, string $uri = '/') => (new DecisionEngine($plan))->decide(new Context($ip, $ua, requestUri: $uri, blockSearchEngines: $setting), $list)->action;

    expect($decide('66.249.66.1', 'Mozilla/5.0'))->toBe($expected)
        ->and($decide('8.8.8.8', 'DuckDuckBot/1.1'))->toBe($expected)
        ->and($decide('8.8.8.8', 'Mozilla/5.0 Firefox/145.0'))->toBe(Action::Allow)
        ->and($decide('66.249.66.1', 'Googlebot/2.1', '/robots.txt'))->toBe(Action::Allow);
})->with([
    [Plan::Scout, true, Action::Block], [Plan::Guardian, true, Action::Block], [Plan::Sentinel, true, Action::Block],
    [Plan::FreeAccount, true, Action::Block], [Plan::NoAccount, true, Action::Block],
    [Plan::Sentinel, false, Action::Allow], [Plan::NoAccount, false, Action::Allow],
]);

it('knows the common search engines without any list, and takes newer names from it', function () {
    $decide = fn (string $ua, ?IpList $list) => (new DecisionEngine(Plan::NoAccount))->decide(new Context('8.8.8.8', $ua, blockSearchEngines: true), $list)->action;
    $list = new IpList(1, 'now', 'full', [], [], Policy::defaults(), [], ['NewSearchBot']);

    expect($decide('Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', null))->toBe(Action::Block)
        ->and($decide('NewSearchBot/1.0', null))->toBe(Action::Allow)
        ->and($decide('NewSearchBot/1.0', $list))->toBe(Action::Block)
        ->and($decide('Mozilla/5.0 (Macintosh) Safari/605.1.15', $list))->toBe(Action::Allow);
});

it('refuses listed search-engine addresses even when the list has no names', function () {
    expect((new DecisionEngine(Plan::Scout))->decide(new Context('66.249.66.1', 'anything', blockSearchEngines: true), $this->list)->reason)->toBe('search_engine_blocked')
        ->and((new DecisionEngine(Plan::Scout))->decide(new Context('8.8.8.8', 'anything', blockSearchEngines: true), $this->list)->action)->toBe(Action::Allow);
});

it('challenges a visitor whose behavior added up, unless something better is known', function () {
    $suspicious = fn (string $ip, array $more = []): Context => new Context(...(['ip' => $ip, 'suspiciousBehavior' => true, 'aiDisallowedPaths' => ['/']] + $more));
    $free = new DecisionEngine(Plan::NoAccount);
    $paid = new DecisionEngine(Plan::Scout);

    expect($free->decide($suspicious('8.8.8.8'), $this->list))->reason->toBe('behavior')->challengeSource->toBe(ChallengeSource::Local)->challengeLevel->toBe('l0')
        ->and($free->decide($suspicious('8.8.8.8'), null)->action)->toBe(Action::Challenge)
        ->and($paid->decide($suspicious('8.8.8.8'), $this->list))->challengeSource->toBe(ChallengeSource::App)->challengeLevel->toBe('medium')
        ->and($paid->decide($suspicious('10.0.0.1'), $this->list))->reason->toBe('behavior')->level->toBe(SuspicionLevel::Low)
        ->and($paid->decide($suspicious('10.0.0.4'), $this->list)->reason)->toBe('listed_confirmed')
        ->and($paid->decide($suspicious('8.8.8.8', ['hasValidAllowToken' => true]), $this->list)->reason)->toBe('allow_token')
        ->and($paid->decide($suspicious('8.8.8.8', ['requestUri' => '/blog/', 'aiAllowedPaths' => ['/blog/']]), $this->list)->action)->toBe(Action::Allow)
        ->and($paid->decide($suspicious('66.249.66.1', ['userAgent' => 'Googlebot/2.1']), $this->list)->reason)->toBe('search_engine');
});

it('refuses a signed AI agent that looks like a browser, except where AI is allowed', function () {
    $signed = fn (string $uri): Context => new Context('8.8.8.8', 'Mozilla/5.0 Chrome/143.0.0.0', requestUri: $uri, aiDisallowedPaths: ['/'], aiAllowedPaths: ['/blog/'], signatureAgent: '"https://chatgpt.com"');
    $engine = new DecisionEngine(Plan::NoAccount);

    expect($engine->decide($signed('/'), null)->reason)->toBe('ai_user_agent')->and($engine->decide($signed('/blog/x'), null)->action)->toBe(Action::Allow);
});
