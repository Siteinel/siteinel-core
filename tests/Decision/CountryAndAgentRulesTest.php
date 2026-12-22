<?php

declare(strict_types=1);

use Siteinel\Core\Decision\Action;
use Siteinel\Core\Decision\Context;
use Siteinel\Core\Decision\Decision;
use Siteinel\Core\Decision\DecisionEngine;
use Siteinel\Core\Decision\Plan;
use Siteinel\Core\Ip\Cidr;
use Siteinel\Core\IpList\BlockEntry;
use Siteinel\Core\IpList\IpList;
use Siteinel\Core\IpList\Policy;
use Siteinel\Core\Stats\Outcome;

function rulesList(): IpList
{
    return new IpList(1, '2026-12-22T00:00:00Z', 'full', [new BlockEntry(Cidr::parse('192.0.2.0/24'), 1.0, 'behavior', true)], [], Policy::defaults(), [], [], ['SlowBot']);
}

it('refuses a closed country on every plan, also after a passed captcha', function (Plan $plan) {
    $decision = (new DecisionEngine($plan))->decide(new Context(ip: '198.51.100.7', hasValidAllowToken: true, country: 'CN', blockedCountries: ['CN']), rulesList());

    expect($decision->reason)->toBe('country_blocked');
})->with(Plan::cases());

it('gives the country file to paid plans only', function () {
    expect(array_values(array_filter(Plan::cases(), static fn (Plan $plan): bool => $plan->hasCountryFile())))->toBe([Plan::Scout, Plan::Guardian, Plan::Sentinel]);
});

it('lets everybody in whose country is unknown or open', function (?string $country) {
    expect((new DecisionEngine(Plan::Scout))->decide(new Context(ip: '198.51.100.7', country: $country, blockedCountries: ['CN']), rulesList())->reason)->toBe('not_listed');
})->with([null, 'DE']);

it('always challenges a chosen user agent, until it passed', function (Plan $plan) {
    $engine = new DecisionEngine($plan);
    $visit = static fn (bool $passed, string $ip = '198.51.100.7', array $open = [], string $uri = '/'): Decision => $engine->decide(new Context(ip: $ip, userAgent: 'SlowBot/1.0', hasValidAllowToken: $passed, blockConfirmed: true, requestUri: $uri, aiAllowedPaths: $open), rulesList());

    expect($visit(false)->reason)->toBe('challenged_user_agent')
        ->and($visit(false)->action)->toBe(Action::Challenge)
        ->and($visit(true)->reason)->toBe('allow_token')
        ->and($visit(false, '192.0.2.1')->action)->toBe(Action::Block) // Confirmed: the stricter rule.
        ->and($visit(false, open: ['/blog/'], uri: '/blog/x')->action)->toBe(Action::Allow)
        ->and($visit(false, uri: '/robots.txt')->action)->toBe(Action::Allow);
})->with([Plan::NoAccount, Plan::Scout]);

it('keeps the names to challenge through storage, and drops unsafe ones', function () {
    $list = IpList::fromArray(['challenge_agents' => ['SlowBot', 'Mozilla', 'Googlebot']] + rulesList()->toArray());

    expect($list?->challengeAgents)->toBe(['SlowBot'])
        ->and($list?->withDelta(2, 'x', [], [], null, null)->challengeAgents)->toBe(['SlowBot'])
        ->and($list?->withDelta(2, 'x', [], [], null, null, challengeAgents: [])->challengeAgents)->toBe([]);
});

it('gives every decision one outcome', function (Action $action, string $reason, Outcome $outcome) {
    expect(Outcome::of(new Decision($action, $reason)))->toBe($outcome);
})->with([
    [Action::Allow, 'not_listed', Outcome::Passed], [Action::Track, 'listed_mid', Outcome::Passed], [Action::Allow, 'allow_token', Outcome::PassedCaptcha],
    [Action::Challenge, 'behavior', Outcome::Challenged], [Action::Block, 'ai_user_agent', Outcome::BlockedAi], [Action::Block, 'search_engine_blocked', Outcome::BlockedSearch],
    [Action::Block, 'listed_confirmed', Outcome::BlockedBot], [Action::Block, 'escalation_high', Outcome::BlockedBot],
    [Action::Block, 'country_blocked', Outcome::BlockedCountry], [Action::Block, 'failed_captchas', Outcome::BlockedCaptchas],
]);
