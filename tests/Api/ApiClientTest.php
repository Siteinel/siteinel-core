<?php

use Siteinel\Core\Api\AdaptiveTimeout;
use Siteinel\Core\Api\ApiClient;
use Siteinel\Core\Api\ApiException;
use Siteinel\Core\Api\ClientConfig;
use Siteinel\Core\Api\FailureType;
use Siteinel\Core\Api\RetrySchedule;
use Siteinel\Core\Api\Transport;
use Siteinel\Core\Api\TransportException;
use Siteinel\Core\Api\TransportResponse;
use Siteinel\Core\Clock\FixedClock;
use Siteinel\Core\Signing\InMemoryNonceStore;
use Siteinel\Core\Signing\RequestVerifier;
use Siteinel\Core\Signing\ResolvedSecret;
use Siteinel\Core\Signing\SecretResolver;
use Siteinel\Core\State\InMemoryStateStore;

final class FakeTransport implements Transport
{
    /** @var list<array{method: string, url: string, headers: array<string, string>, body: string, timeout: int}> */
    public array $sent = [];

    /** @var list<TransportResponse|TransportException> */
    public array $queue = [];

    public function send(string $method, string $url, array $headers, string $body, int $timeoutMs): TransportResponse
    {
        $this->sent[] = ['method' => $method, 'url' => $url, 'headers' => $headers, 'body' => $body, 'timeout' => $timeoutMs];
        $next = array_shift($this->queue) ?? new TransportResponse(200, '{}');
        if ($next instanceof TransportException) {
            throw $next;
        }

        return $next;
    }
}

beforeEach(function () {
    $this->clock = new FixedClock(1_765_000_000);
    $this->state = new InMemoryStateStore;
    $this->transport = new FakeTransport;
    $this->client = new ApiClient(new ClientConfig('https://api.siteinel.test/api/v1', 'example.com', 'wp', '1.0.0'), $this->transport, $this->state, $this->clock);
    $this->client->credentials()->store('sec-1', 'secret-1');
});

function json(int $status, array $body): TransportResponse
{
    return new TransportResponse($status, json_encode($body));
}

it('stores the first secret from the handshake without signing it', function () {
    $this->client->credentials()->clear();
    $this->transport->queue[] = json(201, ['secret_id' => 'sec-0', 'secret' => 'first']);

    $this->client->handshake('482913');

    $sent = $this->transport->sent[0];
    expect($sent['url'])->toBe('https://api.siteinel.test/api/v1/handshake')
        ->and($sent['headers'])->not->toHaveKey('X-Siteinel-Signature')
        ->and(json_decode($sent['body'], true))->toMatchArray(['code' => '482913', 'domain' => 'example.com', 'api_version' => 1, 'plugin_version' => '1.0.0', 'client_type' => 'wp'])
        ->and($this->client->credentials()->current())->toBe(['id' => 'sec-0', 'secret' => 'first']);
});

it('signs calls so the App-side verifier accepts them', function () {
    $this->transport->queue[] = json(200, ['plan' => 'scout']);
    $this->client->account();
    $sent = $this->transport->sent[0];

    $resolver = new class implements SecretResolver
    {
        public function resolve(string $keyId): ?ResolvedSecret
        {
            return new ResolvedSecret('sec-1', 'secret-1', 'example.com');
        }
    };
    $verifier = new RequestVerifier($resolver, new InMemoryNonceStore($this->clock), $this->clock);

    expect($verifier->verify($sent['headers'], 'GET', '/api/v1/account', $sent['body'])->valid)->toBeTrue();
});

it('switches to the next secret the App hands out', function () {
    $this->transport->queue[] = json(200, ['plan' => 'scout', 'next_secret_id' => 'sec-2', 'next_secret' => 'secret-2']);

    $this->client->account();

    expect($this->client->credentials()->current())->toBe(['id' => 'sec-2', 'secret' => 'secret-2']);
});

it('switches to the next secret from response headers, including on signed artifacts and 304', function () {
    $this->transport->queue[] = new TransportResponse(200, (string) json_encode(['version' => 3, 'signature' => 'sig']), ['x-siteinel-next-secret-id' => 'sec-2', 'X-Siteinel-Next-Secret' => 'secret-2']);
    $this->client->ipList(null);
    expect($this->client->credentials()->current())->toBe(['id' => 'sec-2', 'secret' => 'secret-2']);

    $this->transport->queue[] = new TransportResponse(304, '', ['X-Siteinel-Next-Secret-Id' => 'sec-3', 'X-Siteinel-Next-Secret' => 'secret-3']);
    expect($this->client->ipList(3))->toBeNull()
        ->and($this->client->credentials()->current())->toBe(['id' => 'sec-3', 'secret' => 'secret-3']);
});

it('never mixes a rotated secret id and secret from headers and body', function () {
    $this->client->credentials()->store('sec-1', 'secret-1');
    $this->transport->queue[] = new TransportResponse(200, (string) json_encode(['next_secret_id' => 'sec-b', 'next_secret' => 'secret-b']), ['X-Siteinel-Next-Secret-Id' => 'sec-h', 'X-Siteinel-Next-Secret' => '']);

    $this->client->account();

    expect($this->client->credentials()->current())->toBe(['id' => 'sec-b', 'secret' => 'secret-b']);
});

it('treats a redirect as a failure, not an empty success', function () {
    $this->transport->queue[] = new TransportResponse(302, '', ['Location' => 'https://elsewhere.example/']);

    expect(fn () => $this->client->account())->toThrow(ApiException::class, 'unexpected_redirect');

    $this->transport->queue[] = new TransportResponse(301, '');
    expect(fn () => $this->client->ipList(3))->toThrow(ApiException::class);
});

it('counts a missing answer as unreachable, and a refusal as an answer', function (TransportResponse $response, bool $unreachable) {
    $this->transport->queue[] = $response;

    try {
        $this->client->ipCheck('203.0.113.7', 'ua', []);
        $caught = null;
    } catch (ApiException $e) {
        $caught = $e;
    }

    expect($caught?->isUnreachable())->toBe($unreachable);
})->with([
    'redirect' => [new TransportResponse(302, '', ['Location' => 'https://elsewhere.example/']), true],
    'permanent redirect' => [new TransportResponse(308, ''), true],
    'server error' => [new TransportResponse(503, ''), true],
    'plan refusal' => [new TransportResponse(403, '{"error":"plan_required"}'), false],
    'bad signature' => [new TransportResponse(401, '{"error":"invalid_signature"}'), false],
]);

it('uses the adaptive timeout only for visitor-time calls', function () {
    $this->client->ipCheck('203.0.113.7', 'ua', []);
    $this->client->behaviorEvents([]);

    expect($this->transport->sent[0]['timeout'])->toBeGreaterThanOrEqual(AdaptiveTimeout::BASE_MS)->toBeLessThanOrEqual(AdaptiveTimeout::CAP_MS)
        ->and($this->transport->sent[1]['timeout'])->toBe(ClientConfig::BACKGROUND_TIMEOUT_MS);
});

it('computes the adaptive timeout from the median RTT with a 5s cap', function () {
    $timeout = new AdaptiveTimeout(new InMemoryStateStore);
    expect($timeout->visitorTimeoutMs())->toBe(2000);

    foreach ([140, 150, 160] as $rtt) {
        $timeout->record($rtt);
    }
    expect($timeout->medianRttMs())->toBe(150)->and($timeout->visitorTimeoutMs())->toBe(2600);

    foreach (range(1, 20) as $_) {
        $timeout->record(2000);
    }
    expect($timeout->visitorTimeoutMs())->toBe(5000);
});

it('maps App errors including upgrade_required and plan_required', function () {
    $this->transport->queue[] = json(426, ['error' => 'upgrade_required', 'message' => 'Update', 'min_plugin_version' => '1.2.0']);
    $this->transport->queue[] = json(403, ['error' => 'plan_required']);

    expect(fn () => $this->client->account())->toThrow(function (ApiException $e) {
        expect($e->isUpgradeRequired())->toBeTrue()->and($e->payload['min_plugin_version'])->toBe('1.2.0')->and($e->isUnreachable())->toBeFalse();
    });
    expect(fn () => $this->client->ipCheck('1.1.1.1', 'ua', []))->toThrow(fn (ApiException $e) => expect($e->isPlanRequired())->toBeTrue());
});

it('logs network failures and reports them on the next success', function () {
    $this->transport->queue[] = new TransportException(FailureType::Timeout);
    $this->transport->queue[] = new TransportException(FailureType::Timeout);
    $this->transport->queue[] = json(503, ['error' => 'maintenance']);

    foreach (range(1, 3) as $_) {
        try {
            $this->client->mintChallenge('203.0.113.7', 'medium');
        } catch (ApiException $e) {
            expect($e->isUnreachable())->toBeTrue();
        }
    }
    expect($this->client->failures()->consecutiveFailures())->toBe(3)
        ->and($this->client->failures()->pending())->toHaveCount(2);

    $this->transport->queue[] = json(200, ['plan' => 'scout']);
    $this->transport->queue[] = json(202, ['accepted' => 2]);
    $this->client->account();

    $report = end($this->transport->sent);
    $failures = json_decode($report['body'], true)['failures'];
    expect($report['url'])->toEndWith('/client/failures')
        ->and($failures[0])->toMatchArray(['endpoint' => 'challenge/mint', 'error_type' => 'timeout', 'count' => 2])
        ->and($failures[1])->toMatchArray(['error_type' => 'http_5xx', 'http_status' => 503])
        ->and($this->client->failures()->hasPending())->toBeFalse()
        ->and($this->client->failures()->consecutiveFailures())->toBe(0);
});

it('keeps the failure log when the report itself fails', function () {
    $this->transport->queue[] = new TransportException(FailureType::Dns);
    try {
        $this->client->account();
    } catch (ApiException) {
    }
    $this->transport->queue[] = json(200, []);
    $this->transport->queue[] = new TransportException(FailureType::Timeout);

    $this->client->account();

    expect($this->client->failures()->hasPending())->toBeTrue();
});

it('returns null on 304 for the list pull', function () {
    $this->transport->queue[] = new TransportResponse(304, '');

    expect($this->client->ipList(41))->toBeNull()
        ->and($this->transport->sent[0]['url'])->toEndWith('/ip-list?since=41');
});

it('tells the App the scope of the list it holds', function () {
    $this->transport->queue[] = new TransportResponse(304, '');

    $this->client->ipList(41, 'top_n');

    expect($this->transport->sent[0]['url'])->toEndWith('/ip-list?since=41&scope=top_n');
});

it('refuses signed calls before the handshake', function () {
    $this->client->credentials()->clear();

    expect(fn () => $this->client->account())->toThrow(ApiException::class, 'not_connected')
        ->and(fn () => $this->client->ipCheck('203.0.113.7', 'ua', []))
        ->toThrow(fn (ApiException $e) => expect($e->isNotConnected())->toBeTrue()->and($e->isUnreachable())->toBeFalse());
});

it('retries background calls hourly, then daily after six failures', function () {
    expect(RetrySchedule::delayAfter(1))->toBe(3600)
        ->and(RetrySchedule::delayAfter(5))->toBe(3600)
        ->and(RetrySchedule::delayAfter(6))->toBe(86400)
        ->and(RetrySchedule::nextAttemptAt(1000, 7))->toBe(87400);
});

it('substitutes invalid UTF-8 instead of sending an empty signed body', function () {
    $this->client->ipCheck('203.0.113.7', "Bad\xC3\x28UA", []);

    $body = json_decode($this->transport->sent[0]['body'], true);
    expect($body['user_agent'])->toBe("Bad\u{FFFD}(UA")
        ->and($body['domain'])->toBe('example.com');
});

it('refuses an unencodable payload without sending anything', function () {
    expect(fn () => $this->client->ipCheck('203.0.113.7', 'ua', [['score' => NAN]]))
        ->toThrow(fn (ApiException $e) => expect($e->error)->toBe(ApiException::INVALID_PAYLOAD)->and($e->isUnreachable())->toBeFalse())
        ->and($this->transport->sent)->toBe([]);
});

it('defers the failure report from visitor-time calls to the next background call', function () {
    $this->transport->queue[] = new TransportException(FailureType::Timeout);
    try {
        $this->client->account();
    } catch (ApiException) {
    }

    $this->client->ipCheck('203.0.113.7', 'ua', []);
    expect($this->transport->sent)->toHaveCount(2)
        ->and($this->client->failures()->hasPending())->toBeTrue()
        ->and($this->client->failures()->consecutiveFailures())->toBe(0);

    $this->client->account();
    expect(end($this->transport->sent)['url'])->toEndWith('/client/failures')
        ->and($this->client->failures()->hasPending())->toBeFalse();
});

it('sends the push address with a push test when it has one', function () {
    $this->transport->queue = [new TransportResponse(200, '{"ok":true}'), new TransportResponse(200, '{"ok":true}')];

    $this->client->pushTest('https://example.com/blog/?rest_route=/siteinel/v1/push');
    $this->client->pushTest();

    expect(json_decode($this->transport->sent[0]['body'], true))->toMatchArray(['push_url' => 'https://example.com/blog/?rest_route=/siteinel/v1/push'])
        ->and(json_decode($this->transport->sent[1]['body'], true))->not->toHaveKey('push_url');
});
