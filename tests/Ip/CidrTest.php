<?php

use Siteinel\Core\Ip\Cidr;
use Siteinel\Core\Ip\CidrSet;
use Siteinel\Core\Ip\IpAddress;

it('parses IPv4, IPv6, brackets, zone ids and IPv4-mapped IPv6', function () {
    expect(IpAddress::parse('203.0.113.7')->version)->toBe(4)
        ->and(IpAddress::parse('2001:db8::1')->version)->toBe(6)
        ->and(IpAddress::parse('[2001:db8::1]')->toString())->toBe('2001:db8::1')
        ->and(IpAddress::parse('fe80::1%eth0')->toString())->toBe('fe80::1')
        ->and(IpAddress::parse('::ffff:203.0.113.7')->toString())->toBe('203.0.113.7')
        ->and(IpAddress::tryParse('999.1.1.1'))->toBeNull()
        ->and(IpAddress::tryParse('not-an-ip'))->toBeNull();
});

it('normalizes networks and checks membership', function (string $cidr, string $normal, string $inside, string $outside) {
    $c = Cidr::parse($cidr);

    expect($c->toString())->toBe($normal)
        ->and($c->contains(IpAddress::parse($inside)))->toBeTrue()
        ->and($c->contains(IpAddress::parse($outside)))->toBeFalse();
})->with([
    'v4 /24' => ['203.0.113.99/24', '203.0.113.0/24', '203.0.113.255', '203.0.114.0'],
    'v4 /19' => ['66.249.64.0/19', '66.249.64.0/19', '66.249.95.1', '66.249.96.0'],
    'v4 bare' => ['198.51.100.4', '198.51.100.4/32', '198.51.100.4', '198.51.100.5'],
    'v4 /0' => ['0.0.0.0/0', '0.0.0.0/0', '8.8.8.8', '2001:db8::1'],
    'v6 /32' => ['2001:db8:ffff::/32', '2001:db8::/32', '2001:db8:1234::1', '2001:db9::1'],
    'v6 /127' => ['2001:db8::1/127', '2001:db8::/127', '2001:db8::1', '2001:db8::2'],
    'mapped' => ['::ffff:203.0.113.0/120', '203.0.113.0/24', '203.0.113.9', '203.0.112.9'],
    'mapped /96' => ['::ffff:0:0/96', '0.0.0.0/0', '8.8.8.8', '2001:db8::1'],
]);

it('rejects bad CIDRs', function (string $bad) {
    expect(Cidr::tryParse($bad))->toBeNull();
})->with(['203.0.113.0/33', '2001:db8::/129', '203.0.113.0/x', 'nope/8', '203.0.113.0/-1', '::ffff:203.0.113.0/24', '::ffff:203.0.113.0/95']);

it('returns the most specific match', function () {
    $set = new CidrSet;
    $set->add(Cidr::parse('203.0.0.0/16'), 'wide');
    $set->add(Cidr::parse('203.0.113.0/24'), 'narrow');
    $set->add(Cidr::parse('2001:db8::/32'), 'v6');

    expect($set->match(IpAddress::parse('203.0.113.5')))->toBe('narrow')
        ->and($set->match(IpAddress::parse('203.0.1.5')))->toBe('wide')
        ->and($set->match(IpAddress::parse('204.0.0.1')))->toBeNull()
        ->and($set->match(IpAddress::parse('2001:db8::5')))->toBe('v6')
        ->and($set->count())->toBe(3);

    $set->remove(Cidr::parse('203.0.113.0/24'));
    expect($set->match(IpAddress::parse('203.0.113.5')))->toBe('wide')->and($set->count())->toBe(2);
});

it('matches 100k entries fast enough for the request path', function () {
    $set = new CidrSet;
    for ($i = 0; $i < 100_000; $i++) {
        $set->add(Cidr::parse(long2ip(0x0A000000 + $i * 256).'/'.(24 + $i % 9)), $i);
    }
    $probes = [];
    for ($i = 0; $i < 10_000; $i++) {
        $probes[] = IpAddress::parse(long2ip(0x0A000000 + random_int(0, 30_000_000)));
    }

    $start = hrtime(true);
    foreach ($probes as $probe) {
        $set->match($probe);
    }
    $perLookupUs = (hrtime(true) - $start) / 1000 / count($probes);

    // Generous ceiling so CI runners do not flake; typical is a few microseconds.
    expect($perLookupUs)->toBeLessThan(200.0);
});
