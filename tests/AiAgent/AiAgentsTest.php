<?php

use Siteinel\Core\AiAgent\AiAgents;
use Siteinel\Core\SearchEngine\SearchEngines;

it('recognizes declared AI agents', function (string $userAgent) {
    expect(AiAgents::matches($userAgent))->toBeTrue();
})->with([
    'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)',
    'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot',
    'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)',
    'Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)',
    'CCBot/2.0 (https://commoncrawl.org/faq/)',
    'gptbot',
    "GPTBot/1.2 \xC3\x28",
]);

it('leaves browsers, search engines, link previews and lookalike words alone', function (string $userAgent) {
    expect(AiAgents::matches($userAgent))->toBeFalse();
})->with([
    '',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36',
    'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
    'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)',
    'facebookexternalhit/1.1',
    'python-requests/2.31',
    'SoccBot/1.0',
    'NotGPTBotany/1.0',
]);

it('never lists a search-engine crawler as an AI agent', function () {
    foreach (array_merge(...array_values(AiAgents::OPERATORS)) as $token) {
        expect(SearchEngines::claimedOperator($token))->toBeNull();
    }
});

it('adds delivered names to the bundled catalog', function () {
    expect(AiAgents::matches('NewAiBot/1.0'))->toBeFalse()
        ->and(AiAgents::matches('NewAiBot/1.0', ['NewAiBot']))->toBeTrue()
        ->and(AiAgents::matches('GPTBot/1.2', ['NewAiBot']))->toBeTrue();
});

it('refuses delivered names that would block people or search engines', function (string $token, bool $usable) {
    expect(AiAgents::isUsableToken($token))->toBe($usable);
})->with([
    ['NewAiBot', true], ['new-ai.bot_2', true],
    ['Mozilla', false], ['chrome', false], ['Safari', false], ['Mobile', false], ['Edg', false],
    ['Googlebot', false], ['bingbot', false], ['', false], ['a b c', false], ['.*bot', false], ["NewAiBot\n", false],
]);

it('considers every bundled name usable', function () {
    expect(array_filter(array_merge(...array_values(AiAgents::OPERATORS)), fn (string $t) => ! AiAgents::isUsableToken($t)))->toBe([]);
});

it('leaves the AI crawlers of big platforms to the delivered list', function (string $token) {
    expect(AiAgents::matches($token.'/1.0'))->toBeFalse()
        ->and(AiAgents::isUsableToken($token))->toBeTrue()
        ->and(AiAgents::matches($token.'/1.0', [$token]))->toBeTrue();
})->with(['meta-externalagent', 'meta-externalfetcher', 'meta-webindexer', 'Google-CloudVertexBot', 'Amazonbot', 'Bytespider', 'PanguBot', 'DuckAssistBot']);

it('recognizes agents that sign their requests', function (string $header, bool $ai) {
    expect(AiAgents::signs($header))->toBe($ai);
})->with([
    ['"https://chatgpt.com"', true], ['sig1="https://chatgpt.com"', true], ['https://agent.openai.com/x', true], ['"HTTPS://ChatGPT.com."', true],
    ['"https://notchatgpt.com"', false], ['"https://chatgpt.com.example"', false], ['chatgpt', false], ['', false],
]);

it('knows the agents of newer AI companies', function (string $ua) {
    expect(AiAgents::matches($ua))->toBeTrue();
})->with(['Mozilla/5.0 (compatible; DeepSeekBot/1.0)', 'GrokBot/1.0', 'Kimi-User/1.0', 'Manus-User/1.0', 'Claude-Code/2.1', 'ExaBot/1.0', 'img2dataset']);
