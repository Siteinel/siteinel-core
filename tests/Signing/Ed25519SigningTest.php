<?php

use Siteinel\Core\Clock\FixedClock;
use Siteinel\Core\Signing\AppKeyAnnouncement;
use Siteinel\Core\Signing\ArrayPublicKeyResolver;
use Siteinel\Core\Signing\ArtifactSigner;
use Siteinel\Core\Signing\CanonicalJson;
use Siteinel\Core\Signing\Ed25519;
use Siteinel\Core\Signing\InMemoryNonceStore;
use Siteinel\Core\Signing\KeyChain;
use Siteinel\Core\Signing\PushSigner;
use Siteinel\Core\Signing\PushVerifier;
use Siteinel\Core\Signing\VerificationError;

beforeEach(function () {
    $this->clock = new FixedClock(1_765_000_000);
    $this->keys = Ed25519::generateKeyPair();
    $this->resolver = new ArrayPublicKeyResolver(['app-1' => $this->keys['public']]);
    $this->signer = new PushSigner('app-1', $this->keys['secret'], $this->clock);
    $this->verifier = new PushVerifier($this->resolver, new InMemoryNonceStore($this->clock), 'example.com', $this->clock);
    $this->body = '{"type":"test","domain":"example.com","data":{"test_id":"t1"}}';
});

it('signs and verifies raw messages', function () {
    $sig = Ed25519::sign('hello', $this->keys['secret']);

    expect(Ed25519::verify('hello', $sig, $this->keys['public']))->toBeTrue()
        ->and(Ed25519::verify('hellO', $sig, $this->keys['public']))->toBeFalse()
        ->and(Ed25519::verify('hello', 'not-base64!', $this->keys['public']))->toBeFalse()
        ->and(Ed25519::verify('hello', $sig, base64_encode('short')))->toBeFalse();
});

it('accepts a push signed by a trusted App key for this domain', function () {
    $headers = $this->signer->sign('POST', '/wp-json/siteinel/v1/push', $this->body, 'example.com');

    expect($this->verifier->verify($headers, 'POST', '/wp-json/siteinel/v1/push', $this->body, 'example.com')->valid)->toBeTrue();
});

it('rejects a push meant for another domain', function () {
    $headers = $this->signer->sign('POST', '/push', $this->body, 'other.example');

    expect($this->verifier->verify($headers, 'POST', '/push', $this->body)->error)->toBe(VerificationError::BadSignature)
        ->and($this->verifier->verify($headers, 'POST', '/push', $this->body, 'other.example')->error)->toBe(VerificationError::DomainMismatch);
});

it('rejects pushes from an untrusted key, tampered bodies, stale times and replays', function () {
    $intruder = Ed25519::generateKeyPair();
    $forged = (new PushSigner('app-1', $intruder['secret'], $this->clock))->sign('POST', '/push', $this->body, 'example.com');
    $unknown = (new PushSigner('app-9', $intruder['secret'], $this->clock))->sign('POST', '/push', $this->body, 'example.com');
    $good = $this->signer->sign('POST', '/push', $this->body, 'example.com');
    $late = $this->signer->sign('POST', '/push', $this->body, 'example.com');

    expect($this->verifier->verify($forged, 'POST', '/push', $this->body)->error)->toBe(VerificationError::BadSignature)
        ->and($this->verifier->verify($unknown, 'POST', '/push', $this->body)->error)->toBe(VerificationError::UnknownKey)
        ->and($this->verifier->verify($good, 'POST', '/push', $this->body.' ')->error)->toBe(VerificationError::BadSignature)
        ->and($this->verifier->verify($good, 'POST', '/push', $this->body)->valid)->toBeTrue()
        ->and($this->verifier->verify($good, 'POST', '/push', $this->body)->error)->toBe(VerificationError::ReplayedNonce);

    $this->clock->advance(400);
    expect($this->verifier->verify($late, 'POST', '/push', $this->body)->error)->toBe(VerificationError::StaleTimestamp)
        ->and($this->verifier->verify($this->signer->sign('POST', '/push', $this->body, 'example.com'), 'POST', '/push', $this->body)->valid)->toBeTrue();
});

it('produces canonical JSON with sorted keys and kept list order', function () {
    expect(CanonicalJson::encode(['b' => 1, 'a' => ['z' => 1.0, 'y' => '/x'], 'list' => [3, 1]]))
        ->toBe('{"a":{"y":"/x","z":1.0},"b":1,"list":[3,1]}');
});

it('signs artifacts independent of key order and detects tampering', function () {
    $artifact = ['version' => 7, 'block' => [['cidr' => '203.0.113.0/24', 'confidence' => 0.97]]];
    $signed = ArtifactSigner::sign($artifact, 'app-1', $this->keys['secret']);
    $reordered = array_reverse($signed, true);

    expect(ArtifactSigner::verify($signed, $this->resolver))->toBeTrue()
        ->and(ArtifactSigner::verify($reordered, $this->resolver))->toBeTrue();

    $signed['block'][0]['confidence'] = 0.10;
    expect(ArtifactSigner::verify($signed, $this->resolver))->toBeFalse()
        ->and(ArtifactSigner::verify(['version' => 7], $this->resolver))->toBeFalse();
});

it('walks the App key chain forward and rejects a broken link', function () {
    $k2 = Ed25519::generateKeyPair();
    $k3 = Ed25519::generateKeyPair();
    $a2 = AppKeyAnnouncement::create('app-2', $k2['public'], 'app-1', $this->keys['secret']);
    $a3 = AppKeyAnnouncement::create('app-3', $k3['public'], 'app-2', $k2['secret']);

    expect(KeyChain::walk('app-1', $this->keys['public'], [$a2, $a3]))
        ->toBe(['app-1' => $this->keys['public'], 'app-2' => $k2['public'], 'app-3' => $k3['public']]);

    $evil = Ed25519::generateKeyPair();
    $forged = AppKeyAnnouncement::create('app-2', $evil['public'], 'app-1', $evil['secret']);
    expect(KeyChain::walk('app-1', $this->keys['public'], [$forged]))->toBeNull()
        ->and(KeyChain::walk('app-1', $this->keys['public'], [$a3]))->toBeNull();

    expect(AppKeyAnnouncement::fromArray($a2->toArray()))->toEqual($a2)
        ->and(AppKeyAnnouncement::fromArray(['key_id' => 'x']))->toBeNull();
});

it('still rejects a replayed future-edge push at the far end of the window', function () {
    $signer = new PushSigner('app-1', $this->keys['secret'], new FixedClock(1_765_000_000 + 300));
    $headers = $signer->sign('POST', '/push', $this->body, 'example.com');

    expect($this->verifier->verify($headers, 'POST', '/push', $this->body)->valid)->toBeTrue();

    $this->clock->advance(600);
    expect($this->verifier->verify($headers, 'POST', '/push', $this->body)->error)->toBe(VerificationError::ReplayedNonce);
});
