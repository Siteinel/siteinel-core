<?php

use Siteinel\Core\Behavior\EventType;
use Siteinel\Core\Challenge\AllowToken;
use Siteinel\Core\Challenge\DrawnText;
use Siteinel\Core\Challenge\L0Challenge;
use Siteinel\Core\Challenge\L0ChallengeService;
use Siteinel\Core\Challenge\L0Renderer;
use Siteinel\Core\Challenge\ResponseHeaders;
use Siteinel\Core\Challenge\SealedAnswer;

function solve(L0Challenge $c): string
{
    if ($c->kind === 'pick') {
        preg_match('/"(.+)"/', $c->prompt, $m);

        return $m[1];
    }
    preg_match('/(\d+) plus (\d+)/', $c->prompt, $m);
    $words = ['zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten', 'eleven', 'twelve', 'thirteen', 'fourteen', 'fifteen', 'sixteen', 'seventeen', 'eighteen'];

    return $words[(int) $m[1] + (int) $m[2]];
}

beforeEach(function () {
    $this->service = new L0ChallengeService('site-secret');
    $this->t0 = 1_765_000_000_000;
});

it('issues randomized challenges whose options include the answer', function () {
    $kinds = [];
    foreach (range(1, 40) as $_) {
        $c = $this->service->issue('203.0.113.7', $this->t0);
        $kinds[$c->kind] = true;
        expect($c->options)->toHaveCount(6)->toContain(solve($c))
            ->and(base64_decode(strtr(explode('.', $c->token)[0], '-_', '+/')))->not->toContain('"'.solve($c).'"');
    }

    expect(array_keys($kinds))->toContain('pick', 'sum');
});

it('passes a correct answer and issues an allow token bound to the IP', function () {
    $c = $this->service->issue('203.0.113.7', $this->t0);

    $result = $this->service->verify($c->token, strtoupper(solve($c)), '203.0.113.7', $this->t0 + 2000);
    $allow = new AllowToken('site-secret');

    expect($result->passed)->toBeTrue()
        ->and($result->eventType())->toBe(EventType::ChallengePass)
        ->and($allow->isValid($result->allowToken, '203.0.113.7', intdiv($this->t0, 1000) + 60))->toBeTrue()
        ->and($allow->isValid($result->allowToken, '203.0.113.8', intdiv($this->t0, 1000) + 60))->toBeFalse()
        ->and($allow->isValid($result->allowToken, '203.0.113.7', intdiv($this->t0, 1000) + AllowToken::DEFAULT_TTL + 10))->toBeFalse()
        ->and((new AllowToken('other-site'))->isValid($result->allowToken, '203.0.113.7', intdiv($this->t0, 1000)))->toBeFalse();
});

it('fails wrong answers, other IPs, bots that answer too fast, and stale tokens', function () {
    $c = $this->service->issue('203.0.113.7', $this->t0);
    $answer = solve($c);
    $wrong = collect_wrong($c->options, $answer);

    expect($this->service->verify($c->token, $wrong, '203.0.113.7', $this->t0 + 2000)->reason)->toBe('wrong_answer')
        ->and($this->service->verify($c->token, $answer, '198.51.100.1', $this->t0 + 2000)->reason)->toBe('ip_mismatch')
        ->and($this->service->verify($c->token, $answer, '203.0.113.7', $this->t0 + 100)->reason)->toBe('too_fast')
        ->and($this->service->verify($c->token, $answer, '203.0.113.7', $this->t0 + 301_000)->reason)->toBe('expired')
        ->and($this->service->verify($c->token.'x', $answer, '203.0.113.7', $this->t0 + 2000)->passed)->toBeFalse()
        ->and($this->service->verify('garbage', $answer, '203.0.113.7', $this->t0 + 2000)->eventType())->toBe(EventType::ChallengeFail)
        ->and((new L0ChallengeService('other-site'))->verify($c->token, $answer, '203.0.113.7', $this->t0 + 2000)->passed)->toBeFalse();
});

function collect_wrong(array $options, string $answer): string
{
    foreach ($options as $o) {
        if ($o !== $answer) {
            return $o;
        }
    }

    return 'none';
}

it('renders escaped, asset-free HTML with the token and options', function () {
    $c = $this->service->issue('203.0.113.7', $this->t0);
    $html = L0Renderer::render($c, '/page?a=1&b="2"', '<Site>', 'Try again');

    expect($html)->toContain('name="siteinel_l0_token" value="'.$c->token.'"')
        ->toContain('action="/page?a=1&amp;b=&quot;2&quot;"')
        ->toContain('&lt;Site&gt;')
        ->toContain('role="alert"')
        ->not->toContain('<script src')
        ->not->toContain('<Site>');
});

it('shows neither the question nor the choices in the code of the page', function () {
    foreach (range(1, 30) as $_) {
        $c = $this->service->issue('203.0.113.7', $this->t0);
        $html = L0Renderer::render($c, '/');
        // Outside the texts that are the same for everyone.
        $code = strtolower((string) preg_replace('~<style>.*?</style>|aria-label="(?:Choice \\d|The question is[^"]*)"|<p>Please[^<]*</p>~s', '', $html));
        foreach ([...$c->options, $c->prompt] as $secret) {
            expect($code)->not->toMatch('/(?<![a-z0-9])'.preg_quote(strtolower($secret), '/').'(?![a-z0-9])/');
        }
        expect(substr_count($html, '<svg'))->toBe(7)->and(count(array_unique($c->values)))->toBe(6)->and(array_unique(array_map('strlen', $c->values)))->toHaveCount(1);
    }
});

it('accepts the sealed value of the right button and no other', function () {
    $c = $this->service->issue('203.0.113.7', $this->t0);
    $right = array_search(solve($c), $c->options, true);
    foreach ($c->values as $i => $value) {
        expect($this->service->verify($c->token, $value, '203.0.113.7', $this->t0 + 2000)->passed)->toBe($i === $right);
    }
    $other = SealedAnswer::seal(solve($c), 'other-site');
    expect($this->service->verify($c->token, $other, '203.0.113.7', $this->t0 + 2000)->passed)->toBeFalse()
        ->and(SealedAnswer::open($c->values[0].'x', 'site-secret'))->toBeNull()
        ->and(SealedAnswer::open('s1-', 'site-secret'))->toBeNull()
        ->and(SealedAnswer::open('typed by hand', 'site-secret'))->toBe('typed by hand');
});

it('names a token by what is signed, so it cannot be answered twice under another spelling', function () {
    $c = $this->service->issue('203.0.113.7', $this->t0);

    expect(L0ChallengeService::tokenId($c->token))->toBe(L0ChallengeService::tokenId(explode('.', $c->token)[0].'.other'))
        ->not->toBe(L0ChallengeService::tokenId($this->service->issue('203.0.113.7', $this->t0)->token));
});

it('offers the same check by sound', function () {
    $c = $this->service->issueSound('203.0.113.7', $this->t0);
    $html = L0Renderer::render($c, '/');
    $passed = array_values(array_filter(range(0, 12), fn (int $n): bool => $this->service->verify($c->token, " {$n} ", '203.0.113.7', $this->t0 + 2000)->passed));

    expect($c->sound)->toStartWith('RIFF')->and(unpack('V', substr($c->sound, 4, 4))[1])->toBe(strlen($c->sound) - 8)
        ->and($passed)->toHaveCount(1)->and($passed[0])->toBeBetween(2, 7)
        ->and(strlen($html))->toBeLessThan(80_000)
        ->and($html)->toContain('<audio controls')->toContain('name="'.L0Renderer::FIELD_SOUND.'" value="1"')
        ->and(L0Renderer::render($this->service->issue('203.0.113.7', $this->t0), '/'))->toContain('Use sound instead');
});

it('draws every letter and digit differently each time, and refuses what it cannot draw', function () {
    foreach (str_split('abcdefghijklmnopqrstuvwxyz0123456789') as $letter) {
        expect(DrawnText::canDraw($letter))->toBeTrue()->and(DrawnText::svg($letter, 'x'))->not->toBe(DrawnText::svg($letter, 'x'));
    }
    expect(DrawnText::canDraw('Click the words in alphabetical order.'))->toBeTrue()
        ->and(DrawnText::canDraw('Ünique'))->toBeFalse()->and(DrawnText::canDraw(''))->toBeFalse()->and(DrawnText::canDraw('<b>'))->toBeFalse()
        ->and(DrawnText::svg('a', '"><script>'))->not->toContain('<script>');
});

it('sends no-store headers so caches never keep challenge responses', function () {
    expect(ResponseHeaders::noStore())->toMatchArray(['Cache-Control' => 'no-store, private, max-age=0', 'Vary' => 'Cookie, User-Agent']);
});
