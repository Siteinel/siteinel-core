<?php

use Siteinel\Core\IpList\AllowEntry;
use Siteinel\Core\IpList\ApplyOutcome;
use Siteinel\Core\IpList\InMemoryListStore;
use Siteinel\Core\IpList\IpList;
use Siteinel\Core\IpList\IpListUpdater;
use Siteinel\Core\IpList\Policy;
use Siteinel\Core\IpList\SuspicionLevel;
use Siteinel\Core\Signing\ArrayPublicKeyResolver;
use Siteinel\Core\Signing\ArtifactSigner;
use Siteinel\Core\Signing\Ed25519;

beforeEach(function () {
    $this->keys = Ed25519::generateKeyPair();
    $this->store = new InMemoryListStore;
    $this->updater = new IpListUpdater($this->store, new ArrayPublicKeyResolver(['app-1' => $this->keys['public']]));
    $this->sign = fn (array $a): array => ArtifactSigner::sign($a, 'app-1', $this->keys['secret']);
    $this->full = [
        'version' => 10,
        'generated_at' => '2026-12-08T00:00:00Z',
        'scope' => 'full',
        'delta' => false,
        'block' => [
            ['cidr' => '203.0.113.0/24', 'confidence' => 0.97, 'category' => 'ai_crawler', 'confirmed' => true],
            ['cidr' => '198.51.100.4/32', 'confidence' => 0.5, 'category' => 'behavior'],
        ],
        'allow' => [['cidr' => '66.249.64.0/19', 'category' => 'search_engine', 'operator' => 'google']],
        'policy' => ['version' => 3, 'cutoffs' => ['mid' => 0.4, 'high' => 0.7, 'confirmed' => 0.95]],
    ];
});

it('applies a signed full list and matches against it', function () {
    expect($this->updater->apply(($this->sign)($this->full)))->toBe(ApplyOutcome::Applied);

    $list = $this->updater->current();
    expect($list->version)->toBe(10)
        ->and($list->matchBlock('203.0.113.50')->confidence)->toBe(0.97)
        ->and($list->matchBlock('8.8.8.8'))->toBeNull()
        ->and($list->matchAllow('66.249.66.1')->operator)->toBe('google')
        ->and($list->matchBlock('garbage'))->toBeNull()
        ->and($list->policy->version)->toBe(3);
});

it('rejects unsigned, tampered and invalid artifacts without touching the store', function () {
    $signed = ($this->sign)($this->full);
    $tampered = $signed;
    $tampered['block'][0]['confidence'] = 0.1;
    $invalid = ($this->sign)(array_merge($this->full, ['block' => [['cidr' => '300.1.1.1/8', 'confidence' => 0.9]]]));

    expect($this->updater->apply($this->full))->toBe(ApplyOutcome::BadSignature)
        ->and($this->updater->apply($tampered))->toBe(ApplyOutcome::BadSignature)
        ->and($this->updater->apply($invalid))->toBe(ApplyOutcome::Invalid)
        ->and($this->store->load())->toBeNull();
});

it('rejects older or equal versions', function () {
    $this->updater->apply(($this->sign)($this->full));

    expect($this->updater->apply(($this->sign)(array_merge($this->full, ['version' => 10]))))->toBe(ApplyOutcome::Stale)
        ->and($this->updater->apply(($this->sign)(array_merge($this->full, ['version' => 9]))))->toBe(ApplyOutcome::Stale);
});

it('applies the same version again only when a plan change cut it to another scope', function () {
    $free = array_merge($this->full, ['scope' => 'top_n', 'block' => [$this->full['block'][0]]]);
    $this->updater->apply(($this->sign)($free));

    expect($this->updater->apply(($this->sign)($this->full)))->toBe(ApplyOutcome::Applied)
        ->and($this->updater->current()->scope)->toBe('full')->and($this->updater->current()->blockCount())->toBe(2)
        ->and($this->updater->apply(($this->sign)($this->full)))->toBe(ApplyOutcome::Stale)
        ->and($this->updater->apply(($this->sign)(array_merge($free, ['version' => 9]))))->toBe(ApplyOutcome::Stale)
        ->and($this->updater->apply(($this->sign)(array_merge($free, ['delta' => true, 'base_version' => 9]))))->toBe(ApplyOutcome::Stale);
});

it('applies a delta on top of the matching base version', function () {
    $this->updater->apply(($this->sign)($this->full));
    $delta = [
        'version' => 11, 'generated_at' => '2026-12-09T00:00:00Z', 'scope' => 'full', 'delta' => true, 'base_version' => 10,
        'block' => [['cidr' => '192.0.2.0/24', 'confidence' => 0.8, 'category' => 'behavior']],
        'remove' => ['198.51.100.4/32'],
    ];

    expect($this->updater->apply(($this->sign)($delta)))->toBe(ApplyOutcome::Applied);

    $list = $this->updater->current();
    expect($list->version)->toBe(11)
        ->and($list->matchBlock('192.0.2.1')->confidence)->toBe(0.8)
        ->and($list->matchBlock('198.51.100.4'))->toBeNull()
        ->and($list->matchBlock('203.0.113.1'))->not->toBeNull()
        ->and($list->matchAllow('66.249.66.1'))->not->toBeNull()
        ->and($list->policy->version)->toBe(3);
});

it('asks for a full list when a delta does not fit', function () {
    $delta = ['version' => 11, 'generated_at' => 'x', 'delta' => true, 'base_version' => 10, 'block' => []];

    expect($this->updater->apply(($this->sign)($delta)))->toBe(ApplyOutcome::NeedsFullList);

    $this->updater->apply(($this->sign)(array_merge($this->full, ['version' => 9])));
    expect($this->updater->apply(($this->sign)($delta)))->toBe(ApplyOutcome::NeedsFullList);
});

it('round-trips through storage', function () {
    $this->updater->apply(($this->sign)($this->full));
    $restored = IpList::fromArray($this->store->load());

    expect($restored->blockCount())->toBe(2)->and($restored->allowCount())->toBe(1)
        ->and($restored->toArray())->toBe($this->updater->current()->toArray());
});

it('maps confidence to levels with the default cut-offs', function (float $confidence, bool $confirmed, SuspicionLevel $level) {
    expect(Policy::defaults()->levelFor($confidence, $confirmed))->toBe($level);
})->with([
    [0.0, false, SuspicionLevel::Low],
    [0.39, false, SuspicionLevel::Low],
    [0.40, false, SuspicionLevel::Mid],
    [0.69, false, SuspicionLevel::Mid],
    [0.70, false, SuspicionLevel::High],
    [0.99, false, SuspicionLevel::High],
    [0.95, true, SuspicionLevel::Confirmed],
    [0.94, true, SuspicionLevel::High],
]);

it('rejects incoherent policies', function () {
    expect(Policy::fromArray(['version' => 1, 'cutoffs' => ['mid' => 0.8, 'high' => 0.7, 'confirmed' => 0.95]]))->toBeNull()
        ->and(Policy::fromArray(['version' => 1]))->toBeNull()
        ->and(Policy::fromArray(['version' => 2, 'cutoffs' => ['mid' => 0, 'high' => 1, 'confirmed' => 1]])?->high)->toBe(1.0);
});

it('keeps the allow list when a delta sends allow as null', function () {
    $this->updater->apply(($this->sign)($this->full));
    $delta = ['version' => 11, 'generated_at' => 'x', 'scope' => 'full', 'delta' => true, 'base_version' => 10, 'allow' => null];

    expect($this->updater->apply(($this->sign)($delta)))->toBe(ApplyOutcome::Applied)
        ->and($this->updater->current()->allowCount())->toBe(1);
});

it('rejects artifacts whose lists are not lists', function (string $key, mixed $value) {
    $this->updater->apply(($this->sign)($this->full));
    $delta = ['version' => 11, 'generated_at' => 'x', 'scope' => 'full', 'delta' => true, 'base_version' => 10, $key => $value];

    expect($this->updater->apply(($this->sign)($delta)))->toBe(ApplyOutcome::Invalid)
        ->and($this->updater->current()->version)->toBe(10);
})->with([
    'block string' => ['block', 'oops'],
    'remove map' => ['remove', ['a' => '198.51.100.4/32']],
    'allow scalar' => ['allow', 5],
]);

it('asks for a full list when a delta has no base version or another scope', function () {
    $this->updater->apply(($this->sign)($this->full));
    $delta = ['version' => 11, 'generated_at' => 'x', 'scope' => 'full', 'delta' => true, 'base_version' => 10, 'block' => []];
    $noBase = $delta;
    unset($noBase['base_version']);

    expect($this->updater->apply(($this->sign)($noBase)))->toBe(ApplyOutcome::NeedsFullList)
        ->and($this->updater->apply(($this->sign)(array_merge($delta, ['base_version' => '10']))))->toBe(ApplyOutcome::NeedsFullList)
        ->and($this->updater->apply(($this->sign)(array_merge($delta, ['scope' => 'top_n']))))->toBe(ApplyOutcome::NeedsFullList)
        ->and($this->updater->current()->version)->toBe(10)
        ->and($this->updater->apply(($this->sign)($delta)))->toBe(ApplyOutcome::Applied);
});

it('rejects allow entries without an explicit category', function () {
    expect(AllowEntry::fromArray(['cidr' => '66.249.64.0/19', 'operator' => 'google']))->toBeNull()
        ->and(AllowEntry::fromArray(['cidr' => '66.249.64.0/19', 'category' => 7]))->toBeNull()
        ->and(AllowEntry::fromArray(['cidr' => '66.249.64.0/19', 'category' => 'search_engine'])?->operator)->toBe('unknown')
        ->and($this->updater->apply(($this->sign)(array_merge($this->full, ['allow' => [['cidr' => '66.249.64.0/19']]]))))->toBe(ApplyOutcome::Invalid);
});

it('stores delivered AI agent names and skips unusable ones without losing the IP entries', function () {
    $this->updater->apply(($this->sign)($this->full + ['ai_agents' => ['NewAiBot', 'Mozilla', 'Googlebot', 5]]));
    $list = $this->updater->current();

    expect($list->aiAgents)->toBe(['NewAiBot'])->and($list->blockCount())->toBe(2);
});

it('replaces AI agent names from a delta, and keeps them when the delta has none', function () {
    $this->updater->apply(($this->sign)($this->full + ['ai_agents' => ['NewAiBot']]));
    $delta = fn (int $base, array $extra) => ($this->sign)(['version' => $base + 1, 'base_version' => $base, 'generated_at' => 'now', 'scope' => 'full', 'delta' => true, 'block' => []] + $extra);

    expect($this->updater->apply($delta(10, [])))->toBe(ApplyOutcome::Applied)
        ->and($this->updater->current()->aiAgents)->toBe(['NewAiBot'])
        ->and($this->updater->apply($delta(11, ['ai_agents' => ['OtherAiBot']])))->toBe(ApplyOutcome::Applied)
        ->and($this->updater->current()->aiAgents)->toBe(['OtherAiBot']);
});

it('stores search-engine names, skips unsafe ones, and keeps them when a delta has none', function () {
    $this->updater->apply(($this->sign)($this->full + ['search_agents' => ['Googlebot', 'Chrome', 'DuckDuckBot', 5]]));
    $this->updater->apply(($this->sign)(['version' => 11, 'base_version' => 10, 'generated_at' => 'now', 'scope' => 'full', 'delta' => true, 'block' => []]));

    expect($this->updater->current()->version)->toBe(11)
        ->and($this->updater->current()->searchAgents)->toBe(['Googlebot', 'DuckDuckBot']);
});
