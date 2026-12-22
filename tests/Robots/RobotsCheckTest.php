<?php

declare(strict_types=1);

use Siteinel\Core\Robots\Finding;
use Siteinel\Core\Robots\RobotsCheck;

$codes = static fn (array $findings): array => array_map(static fn (Finding $f): string => $f->code.($f->line === null ? '' : '@'.$f->line).($f->subject === '' ? '' : ':'.$f->subject), $findings);

it('has nothing to say about a good file', function () use ($codes) {
    $text = "User-agent: *\nDisallow: /wp-admin/\nAllow: /wp-admin/admin-ajax.php\nDisallow: /llms.txt\n\nUser-agent: GPTBot\nUser-agent: ClaudeBot\nDisallow: /\n\nSitemap: https://example.com/wp-sitemap.xml\n";

    expect($codes(RobotsCheck::check($text, ['GPTBot', 'ClaudeBot'], ['/'], ['/llms.txt'], true, 'https://example.com/wp-sitemap.xml')))->toBe([]);
});

it('finds what is broken, the problems first', function () use ($codes) {
    $text = implode("\n", [
        'Disallow: /early/',            // 1: before any user-agent
        'User-agent: *',                // 2
        'Disallow: /',                  // 3: the whole site
        'Disalow /typo',                // 4
        'Noindex: /x/',                 // 5
        'Disallow: private/',           // 6: no slash, and a secret
        'Allow: /same/',                // 7
        'Disallow: /same/',             // 8
        'Crawl-delay: 10',              // 9
        'Sitemap: /sitemap.xml',        // 10
        '',
        'User-agent: GPTBot',           // 12
        'Allow: /',
        'User-agent: gptbot',           // 14: a second group
        'Disallow: /backup.sql',        // 15
    ]);

    expect($codes(RobotsCheck::check($text, ['GPTBot'], ['/'], [], true, 'https://example.com/s.xml')))->toBe([
        'outside_group@1', 'unknown_line@4:Disalow /typo', 'relative_path@6:private/', 'sitemap_url@10:/sitemap.xml', 'blocks_everything',
        'unknown_field@5:Noindex', 'reveals@6:/private/', 'conflict@8:/same/', 'crawl_delay@9', 'repeated_agent@14:gptbot', 'reveals@15:/backup.sql', 'ai_open:GPTBot',
    ]);
});

it('says which decoys and AI bots robots.txt leaves open', function () use ($codes) {
    $text = "User-agent: *\nDisallow: /wp-admin/\nDisallow: /mcp\n\nUser-agent: ClaudeBot\nDisallow: /members/\n";

    expect($codes(RobotsCheck::check($text, ['GPTBot', 'ClaudeBot', 'CCBot'], ['/members/'], ['/llms.txt', '/mcp'])))->toBe(['decoys_open:/llms.txt', 'ai_open:GPTBot, CCBot'])
        ->and($codes(RobotsCheck::check('', ['GPTBot'], [], ['/mcp'], false)))->toBe(['decoys_open:/mcp']);
});

it('says which URLs the owner opened to AI bots robots.txt still closes to them', function () use ($codes) {
    $text = "User-agent: GPTBot\nUser-agent: ClaudeBot\nDisallow: /\nAllow: /llms.txt\n";

    expect($codes(RobotsCheck::check($text, ['GPTBot', 'ClaudeBot'], ['/'], aiOpen: ['/llms.txt', '/blog/', '/docs/*'])))->toBe(['ai_closed:/blog/ /docs/'])
        ->and($codes(RobotsCheck::check($text, ['GPTBot'], ['/'], aiOpen: ['/llms.txt'])))->toBe([])
        // A bot with no rules of its own follows those for everybody.
        ->and($codes(RobotsCheck::check("User-agent: *\nDisallow: /blog/\n", ['CCBot'], aiOpen: ['/blog/'])))->toBe(['ai_closed:/blog/']);
});

it('closing the site is fine when it should not be found', function () use ($codes) {
    expect($codes(RobotsCheck::check("User-agent: *\nDisallow: /\n", public: false)))->toBe([]);
});

it('picks the longest rule, and Allow on a tie', function (string $path, bool $allowed) {
    $rules = [['disallow', '/shop/'], ['allow', '/shop/public/'], ['disallow', '/*.pdf$'], ['allow', '/tie'], ['disallow', '/tie']];

    expect(RobotsCheck::allowed($path, $rules))->toBe($allowed);
})->with([['/shop/cart', false], ['/shop/public/a', true], ['/a/b.pdf', false], ['/a/b.pdf?x', true], ['/tie', true], ['/', true]]);

it('reads no more than search engines do', function () use ($codes) {
    expect($codes(RobotsCheck::check(str_repeat("# comment\n", 60000))))->toBe(['too_big']);
});
