<?php

declare(strict_types=1);

use Siteinel\Core\Ip\VisitorAddress;

const EDGE = '172.68.10.20'; // Cloudflare

it('finds the visitor behind a proxy that can be recognized', function (string $remote, array $headers, string $address) {
    $visitor = VisitorAddress::detect($remote, $headers['cf'] ?? null, $headers['xff'] ?? null, $headers['real'] ?? null);

    expect($visitor->address)->toBe($address)->and($visitor->claimed)->toBeNull();
})->with([
    'no proxy' => ['8.8.4.4', [], '8.8.4.4'],
    'Cloudflare' => [EDGE, ['cf' => '8.8.8.8', 'xff' => '8.8.8.8'], '8.8.8.8'],
    'Cloudflare over IPv6' => ['2606:4700::1234', ['cf' => '2001:db8::7'], '2001:db8::7'],
    'a proxy on the same server' => ['127.0.0.1', ['xff' => '8.8.8.8'], '8.8.8.8'],
    'a load balancer in the same network' => ['10.0.0.5', ['real' => '8.8.8.8'], '8.8.8.8'],
    'two internal proxies' => ['10.0.0.5', ['xff' => '8.8.8.8, 192.168.1.4'], '8.8.8.8'],
    'Cloudflare, then a proxy on the server' => ['127.0.0.1', ['cf' => '8.8.8.8', 'xff' => '8.8.8.8, '.EDGE, 'real' => EDGE], '8.8.8.8'],
    'what the visitor wrote before the proxy did' => ['10.0.0.5', ['xff' => '1.1.1.1, 8.8.8.8'], '8.8.8.8'],
    'a made-up Cloudflare header through an internal proxy' => ['10.0.0.5', ['cf' => '1.1.1.1', 'xff' => '8.8.8.8'], '8.8.8.8'],
    'a server that already put the visitor in REMOTE_ADDR' => ['8.8.4.4', ['cf' => '8.8.4.4', 'xff' => '8.8.4.4'], '8.8.4.4'],
    'a header without an address' => ['8.8.4.4', ['xff' => 'unknown', 'real' => '1', 'cf' => ''], '8.8.4.4'],
    'an internal proxy that says nothing useful' => ['10.0.0.5', ['xff' => 'unknown'], '10.0.0.5'],
    'headers of the wrong type' => ['8.8.4.4', ['xff' => ['8.8.8.8'], 'real' => 7], '8.8.4.4'],
    'no connection address' => ['', ['xff' => '8.8.8.8'], ''],
]);

it('does not believe the header of a visitor who uses the VPN of Cloudflare', function () {
    $visitor = VisitorAddress::detect('104.28.1.2', '8.8.8.8', null, null);
    expect($visitor->address)->toBe('104.28.1.2')->and($visitor->claimed)->toBe('8.8.8.8');
});

it('never judges a visitor by an address that an unknown sender claims', function (array $headers, string $claimed) {
    $visitor = VisitorAddress::detect('8.8.4.4', $headers['cf'] ?? null, $headers['xff'] ?? null, $headers['real'] ?? null);

    expect($visitor->address)->toBe('8.8.4.4')->and($visitor->claimed)->toBe($claimed);
})->with([
    'X-Forwarded-For' => [['xff' => '9.9.9.9, 1.1.1.1'], '1.1.1.1'],
    'Cloudflare header without Cloudflare' => [['cf' => '1.1.1.1'], '1.1.1.1'],
    'X-Real-IP' => [['real' => '1.1.1.1'], '1.1.1.1'],
    'one that names the proxy, one that names the visitor' => [['xff' => '8.8.4.4', 'real' => '1.1.1.1'], '1.1.1.1'],
]);

it('believes the proxies that the owner named', function () {
    $trusted = ['203.0.113.0/24', 'nonsense'];
    $through = VisitorAddress::detect('203.0.113.9', null, '1.1.1.1, 8.8.8.8, 203.0.113.4', null, $trusted);
    $around = VisitorAddress::detect('8.8.4.4', null, '8.8.8.8', null, $trusted);

    expect($through->address)->toBe('8.8.8.8')->and($through->claimed)->toBeNull()
        ->and($around->address)->toBe('8.8.4.4')->and($around->claimed)->toBe('8.8.8.8');
});

it('reads the header that the owner chose', function (string $remote, mixed $header, array $trusted, string $address, ?string $claimed = null) {
    $visitor = VisitorAddress::fromHeader($remote, $header, $trusted);

    expect($visitor->address)->toBe($address)->and($visitor->claimed)->toBe($claimed);
})->with([
    'from everywhere' => ['8.8.4.4', '1.1.1.1, 8.8.8.8', [], '8.8.8.8'],
    'from the proxy' => ['203.0.113.9', '8.8.8.8', ['203.0.113.9'], '8.8.8.8'],
    'through two proxies' => ['203.0.113.9', '1.1.1.1, 8.8.8.8, 203.0.113.4', ['203.0.113.0/24'], '8.8.8.8'],
    'around the proxy' => ['8.8.4.4', '8.8.8.8', ['203.0.113.9'], '8.8.4.4', '8.8.8.8'],
    'with a port' => ['8.8.4.4', '8.8.8.8:5123', [], '8.8.8.8'],
    'with a port, IPv6' => ['8.8.4.4', '[2001:db8::7]:443', [], '2001:db8::7'],
    'missing' => ['8.8.4.4', null, [], '8.8.4.4'],
    'not an address' => ['8.8.4.4', '8.8.8.8, unknown', [], '8.8.4.4'],
]);
