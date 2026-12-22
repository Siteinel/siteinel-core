<?php

use Siteinel\Core\AiAgent\PathRules;

it('matches like robots.txt Disallow values', function (string $rule, string $uri, bool $expected) {
    expect((new PathRules([$rule]))->matches($uri))->toBe($expected);
})->with([
    'whole site' => ['/', '/anything?x=1', true],
    'prefix' => ['/members/', '/members/area', true],
    'prefix does not match elsewhere' => ['/members/', '/blog/members/', false],
    'prefix with slash leaves the bare path' => ['/members/', '/members', false],
    'wildcard' => ['/*/private', '/a/b/private-notes', true],
    'wildcard miss' => ['/*/private', '/private', false],
    'end anchor' => ['/*.pdf$', '/files/report.pdf', true],
    'end anchor miss' => ['/*.pdf$', '/files/report.pdf.html', false],
    'end anchor ignores an added query' => ['/*.pdf$', '/files/report.pdf?x=1', true],
    'exact path' => ['/pricing$', '/pricing/plans', false],
    'anchored home page' => ['/$', '/', true],
    'anchored home page only' => ['/$', '/about', false],
    'query rule' => ['/?p=', '/?p=12', true],
    'query rule miss' => ['/?p=', '/?page_id=12', false],
    'anchored part cannot overlap the prefix' => ['/ab*b$', '/ab', false],
    'blank rule' => ['  ', '/x', false],
]);

it('cannot be dodged by respelling the URL', function (string $uri) {
    expect((new PathRules(['/members/']))->matches($uri))->toBeTrue();
})->with(['/MEMBERS/a', '//members/a', '/./members/a', '/x/../members/a', '/%6dembers/a', '/%2e/members//a', 'https://example.com/members/a']);

it('matches nothing without rules', function () {
    expect((new PathRules([]))->matches('/'))->toBeFalse();
});

it('stays fast on hostile wildcard rules', function () {
    $start = hrtime(true);
    (new PathRules([str_repeat('/*a', 200).'b$']))->matches('/'.str_repeat('a/', 4000));

    expect((hrtime(true) - $start) / 1e6)->toBeLessThan(200);
});
