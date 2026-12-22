<?php

declare(strict_types=1);

use Siteinel\Core\Country\Countries;
use Siteinel\Core\Country\CountryFile;
use Siteinel\Core\Country\CountryUpdater;
use Siteinel\Core\Country\VisitorCountry;
use Siteinel\Core\Ip\VisitorAddress;
use Siteinel\Core\Signing\ArrayPublicKeyResolver;
use Siteinel\Core\Signing\ArtifactSigner;

function countryPath(string $content): string
{
    $path = tempnam(sys_get_temp_dir(), 'snc');
    file_put_contents($path, $content);

    return $path;
}

function countryBytes(): string
{
    return CountryFile::build([
        ['8.8.8.0', '8.8.8.255', 'US'],
        ['1.0.1.0', '1.0.3.255', 'CN'],
        ['1.0.4.0', '1.0.7.255', 'AU'],
        ['10.0.0.0', '10.255.255.255', 'ZZ'],
        ['224.0.0.0', '255.255.255.255', 'DE'],
        ['2001:200::', '2001:200:ffff:ffff:ffff:ffff:ffff:ffff', 'JP'],
        ['ff00::', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'FR'],
    ], '2026-12');
}

it('finds the country at the edges of a network, and none in a gap', function (string $ip, ?string $country) {
    expect(CountryFile::open(countryPath(countryBytes()))?->country($ip))->toBe($country);
})->with([
    ['0.0.0.0', null], ['1.0.0.255', null], ['1.0.1.0', 'CN'], ['1.0.3.255', 'CN'], ['1.0.4.0', 'AU'], ['1.0.7.255', 'AU'], ['1.0.8.0', null],
    ['8.8.8.8', 'US'], ['8.8.9.0', null], ['10.1.2.3', null], ['255.255.255.255', 'DE'], ['::ffff:8.8.8.8', 'US'],
    ['2001:200::1', 'JP'], ['2001:201::', null], ['2001:1ff:ffff::', null], ['ffff::1', 'FR'], ['nonsense', null],
]);

it('refuses a file that is cut off or something else', function () {
    expect(CountryFile::open(countryPath(substr(countryBytes(), 0, -1))))->toBeNull()
        ->and(CountryFile::open(countryPath('<html>')))->toBeNull()
        ->and(CountryFile::open('/nowhere'))->toBeNull();
});

it('replaces the file only with one the App signed', function () {
    $pair = sodium_crypto_sign_keypair();
    $keys = new ArrayPublicKeyResolver(['k1' => base64_encode(sodium_crypto_sign_publickey($pair))]);
    $signed = ArtifactSigner::sign(CountryUpdater::pack(countryBytes(), '2026-12'), 'k1', base64_encode(sodium_crypto_sign_secretkey($pair)));
    $path = countryPath('old');

    expect(CountryUpdater::apply(['version' => '2027-01'] + $signed, $keys, $path))->toBeFalse()
        ->and(file_get_contents($path))->toBe('old')
        ->and(CountryUpdater::apply($signed, $keys, $path))->toBeTrue()
        ->and(CountryFile::open($path)?->version)->toBe('2026-12');
});

it('believes Cloudflare only on a connection from Cloudflare', function () {
    $file = CountryFile::open(countryPath(countryBytes()));
    $real = VisitorAddress::detect('173.245.48.5', '8.8.8.8', null, null);
    $forged = VisitorAddress::detect('1.0.1.7', '8.8.8.8', null, null);
    $behindOwn = VisitorAddress::detect('10.0.0.1', null, '1.0.1.7', null);

    expect(VisitorCountry::find($real, 'DE', null, $file))->toBe('DE')
        ->and(VisitorCountry::find($real, 'XX', null, $file))->toBe('US')
        ->and(VisitorCountry::find($real, 'T1', null, $file))->toBe('US')
        ->and(VisitorCountry::find($forged, 'DE', null, $file))->toBe('CN')
        ->and(VisitorCountry::find($behindOwn, 'DE', null, $file))->toBe('CN');
});

it('believes the header the owner named only from a proxy it believes', function () {
    $file = CountryFile::open(countryPath(countryBytes()));

    expect(VisitorCountry::find(VisitorAddress::fromHeader('203.0.113.9', '8.8.8.8', ['203.0.113.9/32']), null, 'fr', $file))->toBe('FR')
        ->and(VisitorCountry::find(VisitorAddress::fromHeader('1.0.1.7', '8.8.8.8', ['203.0.113.9/32']), null, 'FR', $file))->toBe('CN');
});

it('cleans up what an owner chose', function () {
    expect(Countries::codes(['cn', 'CN', 'XX', 'T1', 7, 'ru']))->toBe(['CN', 'RU'])
        ->and(Countries::codes("cn, ru\nxx"))->toBe(['CN', 'RU'])
        ->and(Countries::codes(null))->toBe([])
        ->and(count(Countries::names()))->toBeGreaterThan(240)
        ->and(Countries::name('DE'))->toBe('Germany');
});
