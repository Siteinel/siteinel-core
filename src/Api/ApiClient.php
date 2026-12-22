<?php

declare(strict_types=1);

namespace Siteinel\Core\Api;

use JsonException;
use Siteinel\Core\Clock\Clock;
use Siteinel\Core\Clock\SystemClock;
use Siteinel\Core\Signing\RequestSigner;
use Siteinel\Core\State\StateStore;

/**
 * Transport-agnostic client for the v1 API. Adds the common envelope and signed headers,
 * picks the timeout (adaptive for visitor-time calls), applies secret rotation, logs failures
 * and reports them on the next success.
 */
final class ApiClient
{
    private Clock $clock;

    private Credentials $credentials;

    private AdaptiveTimeout $timeout;

    private FailureLog $failures;

    public function __construct(
        private ClientConfig $config,
        private Transport $transport,
        StateStore $state,
        ?Clock $clock = null,
    ) {
        $this->clock = $clock ?? new SystemClock;
        $this->credentials = new Credentials($state);
        $this->timeout = new AdaptiveTimeout($state);
        $this->failures = new FailureLog($state, $this->clock);
    }

    public function credentials(): Credentials
    {
        return $this->credentials;
    }

    public function timeout(): AdaptiveTimeout
    {
        return $this->timeout;
    }

    public function failures(): FailureLog
    {
        return $this->failures;
    }

    /**
     * @param  string|null  $pushUrl  Where this site receives pushes; null for the App's default address.
     * @return array<string, mixed>
     */
    public function handshake(string $code, ?string $pushUrl = null): array
    {
        $response = $this->call('POST', 'handshake', ['code' => $code] + ($pushUrl === null ? [] : ['push_url' => $pushUrl]), signed: false, visitorTime: false);
        $id = $response['secret_id'] ?? $response['key_id'] ?? null;
        if (is_string($id) && is_string($response['secret'] ?? null)) {
            $this->credentials->store($id, $response['secret']);
        }

        return $response;
    }

    /** @return array<string, mixed> */
    public function account(): array
    {
        return $this->call('GET', 'account');
    }

    /**
     * Guardian/Sentinel behavior escalation. Visitor-time: adaptive timeout.
     *
     * @param  list<array<string, mixed>>  $signals
     * @return array<string, mixed>
     */
    public function ipCheck(string $ip, string $userAgent, array $signals): array
    {
        return $this->call('POST', 'ip-check', ['ip' => $ip, 'user_agent' => $userAgent, 'signals' => $signals, 'local_level' => 'none'], visitorTime: true);
    }

    /** @return array<string, mixed> */
    public function mintChallenge(string $ip, string $level): array
    {
        return $this->call('POST', 'challenge/mint', ['ip' => $ip, 'level' => $level], visitorTime: true);
    }

    /** @return array<string, mixed> */
    public function verifyChallenge(string $challengeId, string $answer, string $ip): array
    {
        return $this->call('POST', 'challenge/verify', ['challenge_id' => $challengeId, 'answer' => $answer, 'ip' => $ip], visitorTime: true);
    }

    /**
     * @param  list<array<string, mixed>>  $events
     * @return array<string, mixed>
     */
    public function behaviorEvents(array $events): array
    {
        return $this->call('POST', 'behavior/events', ['schema' => 1, 'events' => $events]);
    }

    /**
     * @param  int|null  $since  Version of the list the site holds.
     * @param  string|null  $scope  Scope of that list, so the App can tell when a plan change calls for another one.
     * @return array<string, mixed>|null Null on 304 (nothing newer the plan is entitled to).
     */
    public function ipList(?int $since, ?string $scope = null): ?array
    {
        $query = $since !== null ? http_build_query(array_filter(['since' => $since, 'scope' => $scope], static fn (mixed $v): bool => $v !== null), '', '&') : '';
        $response = $this->call('GET', 'ip-list'.($query !== '' ? '?'.$query : ''), allowNotModified: true);

        return $response === [] ? null : $response;
    }

    /**
     * @param  string|null  $pushUrl  Where this site receives pushes, so the App uses the current address.
     * @return array<string, mixed>
     */
    public function pushTest(?string $pushUrl = null): array
    {
        return $this->call('POST', 'push/test', $pushUrl === null ? [] : ['push_url' => $pushUrl]);
    }

    /**
     * Requests per hour and outcome (Stats\Outcome). Numbers only. Sending an hour again replaces it.
     *
     * @param  list<array{hour: string, counts: array<string, int>}>  $hours
     * @return array<string, mixed>
     */
    public function visits(array $hours): array
    {
        return $this->call('POST', 'visits', ['schema' => 1, 'hours' => $hours]);
    }

    /**
     * The signed country file, for CountryUpdater.
     *
     * @param  string|null  $have  Version the site holds.
     * @return array<string, mixed>|null Null when that is the newest.
     */
    public function countries(?string $have): ?array
    {
        $response = $this->call('GET', 'countries'.($have === null ? '' : '?have='.rawurlencode($have)), allowNotModified: true);

        return $response === [] ? null : $response;
    }

    /** @return array<string, mixed> */
    public function meta(): array
    {
        return $this->call('GET', 'meta', signed: false);
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    private function call(string $method, string $endpoint, array $payload = [], bool $signed = true, bool $visitorTime = false, bool $allowNotModified = false, bool $reportFailures = true): array
    {
        $body = $method === 'GET' ? '' : self::encode(array_merge($this->envelope(), $payload));
        $headers = ['Accept' => 'application/json', 'User-Agent' => 'Siteinel/'.$this->config->clientVersion.' ('.$this->config->clientType.')'];
        if ($method !== 'GET') {
            $headers['Content-Type'] = 'application/json';
        }

        if ($signed) {
            $credentials = $this->credentials->current();
            if ($credentials === null) {
                throw new ApiException(ApiException::NOT_CONNECTED, 0, FailureType::Other);
            }
            $headers += (new RequestSigner($this->clock))->sign($method, $this->config->path($endpoint), $body, $this->config->domain, $credentials['id'], $credentials['secret']);
        }

        $timeoutMs = $visitorTime ? $this->timeout->visitorTimeoutMs() : ClientConfig::BACKGROUND_TIMEOUT_MS;
        $logName = explode('?', $endpoint, 2)[0];
        $started = hrtime(true);

        try {
            $response = $this->transport->send($method, $this->config->url($endpoint), $headers, $body, $timeoutMs);
        } catch (TransportException $e) {
            $this->failures->record($logName, $e->type, null, $timeoutMs, $this->timeout->medianRttMs());

            throw new ApiException($e->type->value, 0, $e->type);
        }

        $this->timeout->record(intdiv(hrtime(true) - $started, 1_000_000));

        // The failure report is a background call (15s timeout): never make a visitor wait on it.
        $reportFailures = $reportFailures && ! $visitorTime;

        if ($allowNotModified && $response->status === 304) {
            $this->rotate([], $response->headers);
            $this->afterSuccess($reportFailures);

            return [];
        }

        $json = $response->json() ?? [];

        if ($response->status >= 300 && $response->status < 400) {
            // Redirects are never followed (signed paths must not move) and never count as success.
            $this->failures->record($logName, FailureType::Other, $response->status, $timeoutMs, $this->timeout->medianRttMs());

            throw new ApiException('unexpected_redirect', $response->status, FailureType::Other, $json);
        }

        if ($response->status >= 400) {
            $type = match (true) {
                $response->status >= 500 => FailureType::Http5xx,
                ($json['error'] ?? null) === 'invalid_signature' => FailureType::InvalidSignature,
                default => FailureType::Http4xx,
            };
            if ($response->status >= 500) {
                $this->failures->record($logName, $type, $response->status, $timeoutMs, $this->timeout->medianRttMs());
            }

            throw new ApiException(is_string($json['error'] ?? null) ? $json['error'] : 'http_'.$response->status, $response->status, $type, $json);
        }

        $this->rotate($json, $response->headers);
        $this->afterSuccess($reportFailures);

        return $json;
    }

    /**
     * Visitor input (user agents, paths) may carry invalid UTF-8: substitute it rather than let
     * json_encode() return false and send a signed empty body. Anything else unencodable
     * (NAN, INF) is refused before a request is made.
     *
     * @param  array<string, mixed>  $data
     */
    private static function encode(array $data): string
    {
        try {
            return json_encode($data, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new ApiException(ApiException::INVALID_PAYLOAD, 0, FailureType::Other, ['message' => $e->getMessage()]);
        }
    }

    /** @return array{plugin_version: string, api_version: int, domain: string, client_type: string} */
    private function envelope(): array
    {
        return [
            'plugin_version' => $this->config->clientVersion,
            'api_version' => ClientConfig::API_VERSION,
            'domain' => $this->config->domain,
            'client_type' => $this->config->clientType,
        ];
    }

    /** @param  array<string, mixed>  $json */
    /**
     * The App hands out the successor secret in X-Siteinel-Next-Secret-Id / X-Siteinel-Next-Secret
     * headers (always, including 304 and signed artifacts whose body it cannot touch), and in
     * the body of unsigned JSON responses.
     *
     * @param  array<string, mixed>  $json
     * @param  array<string, string>  $headers
     */
    private function rotate(array $json, array $headers): void
    {
        // Take the pair from one place only, so a half-present header can never mix with the body.
        $lower = array_change_key_case($headers, CASE_LOWER);
        foreach ([[$lower['x-siteinel-next-secret-id'] ?? null, $lower['x-siteinel-next-secret'] ?? null], [$json['next_secret_id'] ?? null, $json['next_secret'] ?? null]] as [$id, $secret]) {
            if (is_string($id) && $id !== '' && is_string($secret) && $secret !== '') {
                $this->credentials->store($id, $secret);

                return;
            }
        }
    }

    private function afterSuccess(bool $reportFailures): void
    {
        $this->failures->recordSuccess();

        if (! $reportFailures || ! $this->failures->hasPending() || $this->credentials->current() === null) {
            return;
        }

        try {
            $this->call('POST', 'client/failures', ['failures' => $this->failures->pending()], reportFailures: false);
            $this->failures->clear();
        } catch (ApiException) {
            // Keep the log; it goes out with the next success.
        }
    }
}
