<?php

use Siteinel\Core\Challenge\AppChallengeRenderer;
use Siteinel\Core\Challenge\SealedAnswer;

$secret = str_repeat('k', 64);

test('a puzzle is drawn without the words in the code, and its answer reads back', function () use ($secret) {
    $html = AppChallengeRenderer::render(['challenge_id' => 'ch_1', 'renderer' => 'challenge.medium.pick', 'payload' => ['mode' => 'single', 'prompt' => 'Pick the animal', 'options' => ['tiger', 'river']]], '/page', $secret);

    expect($html)->toContain('value="ch_1"')->toContain('action="/page"')->not->toContain('tiger')->not->toContain('Pick the animal')
        ->and(AppChallengeRenderer::answerFrom([AppChallengeRenderer::FIELD_ANSWER => SealedAnswer::seal('tiger', $secret)], $secret))->toBe('tiger')
        ->and(AppChallengeRenderer::answerFrom([AppChallengeRenderer::FIELD_TYPED => ' one; two '], $secret))->toBe('one,two');
});

test('a puzzle this version does not know is not drawn', function (array $minted) use ($secret) {
    expect(AppChallengeRenderer::render($minted, '/', $secret))->toBeNull();
})->with([
    'nothing' => [[]],
    'new renderer' => [['challenge_id' => 'a', 'renderer' => 'challenge.next.video', 'payload' => ['mode' => 'single', 'options' => ['a']]]],
    'no options' => [['challenge_id' => 'a', 'renderer' => 'challenge.light.click', 'payload' => ['mode' => 'single', 'options' => []]]],
]);
