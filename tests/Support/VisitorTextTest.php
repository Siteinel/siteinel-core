<?php

use Siteinel\Core\Challenge\L0ChallengeService;
use Siteinel\Core\Challenge\L0Renderer;
use Siteinel\Core\Support\VisitorText;

it('picks the visitor language from Accept-Language', function (mixed $header, string $expected) {
    expect(VisitorText::negotiate($header))->toBe($expected);
})->with([
    'missing' => [null, 'en'],
    'empty' => ['', 'en'],
    'not a string' => [['es'], 'en'],
    'plain' => ['es', 'es'],
    'region' => ['pt-BR,pt;q=0.9,en;q=0.8', 'pt'],
    'first supported wins' => ['nl-NL, de;q=0.8, fr;q=0.7', 'de'],
    'weight beats order' => ['fr;q=0.5, ja;q=0.9', 'ja'],
    'tie keeps order' => ['it;q=0.8, es;q=0.8', 'it'],
    'unsupported only' => ['nl, sv', 'en'],
    'zero weight is refused' => ['es;q=0', 'en'],
    'case' => ['DE-de', 'de'],
    'wildcard' => ['*', 'en'],
    'junk' => ["es\r\nX: y, <script>", 'en'],
    'junk then good' => ['<b>, fr', 'fr'],
]);

it('reads at most 20 parts of a long header', function () {
    expect(VisitorText::negotiate(str_repeat('xx,', 20).'es'))->toBe('en');
});

it('has every text in every language, with the same placeholders', function () {
    foreach (VisitorText::all() as $english => $byLang) {
        foreach (array_diff(VisitorText::LANGUAGES, ['en']) as $lang) {
            expect($byLang)->toHaveKey($lang);
            preg_match_all('/%[sd]/', $english, $want);
            preg_match_all('/%[sd]/', $byLang[$lang], $got);
            expect($got[0])->toBe($want[0], "{$lang}: {$english}");
        }
    }
});

it('falls back to English for unknown text or language', function () {
    expect(VisitorText::get('Not in the table', 'es'))->toBe('Not in the table')
        ->and(VisitorText::get('Continue', 'xx'))->toBe('Continue')
        ->and(VisitorText::get('Continue', 'de'))->toBe('Weiter');
});

it('renders the challenge page in the visitor language', function () {
    $service = new L0ChallengeService('site-secret');
    $html = L0Renderer::render($service->issue('203.0.113.5', 1_765_000_000_000), 'https://example.com/x', 'Shop', 'That was not right. Please try again.', 'fr');

    expect($html)->toContain('<html lang="fr">')
        ->toContain('Shop — vérification rapide')
        ->toContain('Veuillez confirmer que vous êtes une personne pour continuer.')
        ->toContain('Ce n&#039;est pas correct. Veuillez réessayer.')
        ->toContain('Vous ne voyez pas l&#039;image ? Utilisez le son')
        ->not->toContain('Please confirm');
});

it('renders the sound check in the visitor language', function () {
    $service = new L0ChallengeService('site-secret');
    $html = L0Renderer::render($service->issueSound('203.0.113.5', 1_765_000_000_000), 'https://example.com/x', lang: 'ja');

    expect($html)->toContain('<html lang="ja">')
        ->toContain('高いビープ音は何回聞こえますか')
        ->toContain('>続行</button>');
});

it('keeps English for a language it does not know', function () {
    $service = new L0ChallengeService('site-secret');
    $html = L0Renderer::render($service->issue('203.0.113.5', 1_765_000_000_000), 'https://example.com/x', lang: '"><script>');

    expect($html)->toContain('<html lang="en">')->not->toContain('<script>');
});
