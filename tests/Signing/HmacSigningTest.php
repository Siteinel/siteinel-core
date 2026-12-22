<?php

use Siteinel\Core\Clock\FixedClock;
use Siteinel\Core\Signing\CanonicalRequest;
use Siteinel\Core\Signing\Headers;
use Siteinel\Core\Signing\InMemoryNonceStore;
use Siteinel\Core\Signing\RequestSigner;
use Siteinel\Core\Signing\RequestVerifier;
use Siteinel\Core\Signing\ResolvedSecret;
use Siteinel\Core\Signing\SecretResolver;
use Siteinel\Core\Signing\VerificationError;

function secrets(array $rows): SecretResolver
{
    return new class($rows) implements SecretResolver
    {
        public function __construct(private array $rows) {}

        public function resolve(string $keyId): ?ResolvedSecret
        {
            return $this->rows[$keyId] ?? null;
        }
    };
}

beforeEach(function () {
    $this->clock = new FixedClock(1_765_000_000);
    $this->secret = new ResolvedSecret('key-1', 'shh-secret', 'example.com');
    $this->verifier = new RequestVerifier(secrets(['key-1' => $this->secret]), new InMemoryNonceStore($this->clock), $this->clock);
    $this->signer = new RequestSigner($this->clock);
    $this->body = '{"domain":"example.com","events":[]}';
});

it('builds the canonical string from the contract', function () {
    $canonical = new CanonicalRequest('post', 'api/v1/behavior/events?x=1', 1700000000, 'n-1', 'Example.COM.', 'body');

    expect($canonical->toString())->toBe("POST\n/api/v1/behavior/events\n1700000000\nn-1\nexample.com\n".hash('sha256', 'body'));
});

it('never puts the secret in the headers', function () {
    $headers = $this->signer->sign('POST', '/api/v1/behavior/events', $this->body, 'example.com', 'key-1', 'shh-secret');

    expect(implode('|', $headers))->not->toContain('shh-secret')
        ->and(array_keys($headers))->toBe([Headers::KEY, Headers::TIMESTAMP, Headers::NONCE, Headers::SIGNATURE]);
});

it('accepts a correctly signed request', function () {
    $headers = $this->signer->sign('POST', '/api/v1/behavior/events', $this->body, 'example.com', 'key-1', 'shh-secret');

    $result = $this->verifier->verify($headers, 'POST', '/api/v1/behavior/events', $this->body, 'example.com');

    expect($result->valid)->toBeTrue()->and($result->keyId)->toBe('key-1');
});

it('reads headers case-insensitively and as lists', function () {
    $headers = $this->signer->sign('POST', '/p', $this->body, 'example.com', 'key-1', 'shh-secret');
    $lowered = [];
    foreach ($headers as $k => $v) {
        $lowered[strtolower($k)] = [$v];
    }

    expect($this->verifier->verify($lowered, 'POST', '/p', $this->body)->valid)->toBeTrue();
});

it('rejects a tampered body, method or path', function (string $method, string $path, string $body) {
    $headers = $this->signer->sign('POST', '/p', $this->body, 'example.com', 'key-1', 'shh-secret');

    expect($this->verifier->verify($headers, $method, $path, $body)->error)->toBe(VerificationError::BadSignature);
})->with([
    'body' => ['POST', '/p', '{"domain":"example.com","events":[1]}'],
    'method' => ['PUT', '/p', '{"domain":"example.com","events":[]}'],
    'path' => ['POST', '/other', '{"domain":"example.com","events":[]}'],
]);

it('rejects a request signed with the wrong secret', function () {
    $headers = $this->signer->sign('POST', '/p', $this->body, 'example.com', 'key-1', 'guessed');

    expect($this->verifier->verify($headers, 'POST', '/p', $this->body)->error)->toBe(VerificationError::BadSignature);
});

it('rejects a secret used for another domain', function () {
    $headers = $this->signer->sign('POST', '/p', $this->body, 'other.example', 'key-1', 'shh-secret');

    expect($this->verifier->verify($headers, 'POST', '/p', $this->body)->error)->toBe(VerificationError::BadSignature)
        ->and($this->verifier->verify($headers, 'POST', '/p', $this->body, 'other.example')->error)->toBe(VerificationError::DomainMismatch);
});

it('rejects timestamps outside the five minute window', function (int $skew) {
    $headers = $this->signer->sign('POST', '/p', $this->body, 'example.com', 'key-1', 'shh-secret');
    $this->clock->advance($skew);

    expect($this->verifier->verify($headers, 'POST', '/p', $this->body)->error)->toBe(VerificationError::StaleTimestamp);
})->with([301, -301]);

it('accepts timestamps at the edge of the window', function () {
    $headers = $this->signer->sign('POST', '/p', $this->body, 'example.com', 'key-1', 'shh-secret');
    $this->clock->advance(300);

    expect($this->verifier->verify($headers, 'POST', '/p', $this->body)->valid)->toBeTrue();
});

it('rejects a replayed nonce', function () {
    $headers = $this->signer->sign('POST', '/p', $this->body, 'example.com', 'key-1', 'shh-secret');

    expect($this->verifier->verify($headers, 'POST', '/p', $this->body)->valid)->toBeTrue()
        ->and($this->verifier->verify($headers, 'POST', '/p', $this->body)->error)->toBe(VerificationError::ReplayedNonce);
});

it('does not burn a nonce for a forged request', function () {
    $forged = $this->signer->sign('POST', '/p', $this->body, 'example.com', 'key-1', 'wrong', 'shared-nonce');
    $real = $this->signer->sign('POST', '/p', $this->body, 'example.com', 'key-1', 'shh-secret', 'shared-nonce');

    expect($this->verifier->verify($forged, 'POST', '/p', $this->body)->valid)->toBeFalse()
        ->and($this->verifier->verify($real, 'POST', '/p', $this->body)->valid)->toBeTrue();
});

it('rejects unknown keys and missing headers', function () {
    $headers = $this->signer->sign('POST', '/p', $this->body, 'example.com', 'key-404', 'shh-secret');

    expect($this->verifier->verify($headers, 'POST', '/p', $this->body)->error)->toBe(VerificationError::UnknownKey)
        ->and($this->verifier->verify([], 'POST', '/p', $this->body)->error)->toBe(VerificationError::MissingHeaders)
        ->and($this->verifier->verify(array_merge($headers, [Headers::TIMESTAMP => 'soon']), 'POST', '/p', $this->body)->error)->toBe(VerificationError::MissingHeaders);
});

it('flags a correctly signed call with a retired secret as a clone', function () {
    $verifier = new RequestVerifier(
        secrets(['old' => new ResolvedSecret('old', 'old-secret', 'example.com', retired: true)]),
        new InMemoryNonceStore($this->clock),
        $this->clock,
    );
    $headers = $this->signer->sign('POST', '/p', $this->body, 'example.com', 'old', 'old-secret');

    $result = $verifier->verify($headers, 'POST', '/p', $this->body);

    expect($result->error)->toBe(VerificationError::SecretRetired)
        ->and($result->error->apiCode())->toBe('secret_retired')
        ->and(VerificationError::BadSignature->apiCode())->toBe('invalid_signature');
});

it('still rejects a replay of a future-edge request at the far end of the window', function () {
    $signer = new RequestSigner(new FixedClock(1_765_000_000 + RequestVerifier::DEFAULT_WINDOW_SECONDS));
    $headers = $signer->sign('POST', '/api/v1/ip-check', $this->body, 'example.com', 'key-1', 'shh-secret');

    expect($this->verifier->verify($headers, 'POST', '/api/v1/ip-check', $this->body)->valid)->toBeTrue();

    $this->clock->advance(RequestVerifier::DEFAULT_WINDOW_SECONDS * 2);
    expect($this->verifier->verify($headers, 'POST', '/api/v1/ip-check', $this->body)->error)->toBe(VerificationError::ReplayedNonce);
});
