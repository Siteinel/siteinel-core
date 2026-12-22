<?php

declare(strict_types=1);

namespace Siteinel\Core\Behavior;

use Siteinel\Core\Ip\IpAddress;
use Siteinel\Core\Support\Utf8;

/**
 * One behavior event, limited to the fields the contract allows: IP, user agent, path (no query
 * string), time, and numeric meta. Never cookies, form data, identity or page content.
 */
final class Event
{
    public const SCHEMA = 1;

    public const MAX_UA_LENGTH = 512;

    public const MAX_PATH_LENGTH = 512;

    /** @param  array<string, int|float>  $meta */
    private function __construct(
        public readonly EventType $type,
        public readonly string $ip,
        public readonly string $userAgent,
        public readonly string $path,
        public readonly int $at,
        public readonly array $meta,
    ) {}

    /**
     * Invalid UTF-8 in the user agent or path is replaced, so events always JSON-encode.
     *
     * @param  array<array-key, mixed>  $meta  Non-numeric or non-finite values and non-string keys are dropped.
     */
    public static function make(EventType $type, string $ip, string $userAgent, string $path, int $at, array $meta = []): ?self
    {
        $address = IpAddress::tryParse($ip);
        if ($address === null) {
            return null;
        }

        $clean = [];
        foreach ($meta as $key => $value) {
            if (is_string($key) && (is_int($value) || (is_float($value) && is_finite($value)))) {
                $clean[$key] = $value;
            }
        }

        return new self($type, $address->toString(), Utf8::clean($userAgent, self::MAX_UA_LENGTH), self::cleanPath($path), $at, $clean);
    }

    public static function cleanPath(string $path): string
    {
        $path = explode('#', explode('?', $path, 2)[0], 2)[0];

        return Utf8::clean('/'.ltrim($path, '/'), self::MAX_PATH_LENGTH);
    }

    /** @return array{type: string, ip: string, user_agent: string, path: string, at: string, meta: array<string, int|float>} */
    public function toArray(): array
    {
        return [
            'type' => $this->type->value,
            'ip' => $this->ip,
            'user_agent' => $this->userAgent,
            'path' => $this->path,
            'at' => gmdate('Y-m-d\TH:i:s\Z', $this->at),
            'meta' => $this->meta,
        ];
    }

    /** @param  array<string, mixed>  $data */
    public static function fromArray(array $data): ?self
    {
        $type = is_string($data['type'] ?? null) ? EventType::tryFrom($data['type']) : null;
        $at = is_string($data['at'] ?? null) ? strtotime($data['at']) : false;
        if ($type === null || $at === false || ! is_string($data['ip'] ?? null)) {
            return null;
        }

        return self::make(
            $type,
            $data['ip'],
            is_string($data['user_agent'] ?? null) ? $data['user_agent'] : '',
            is_string($data['path'] ?? null) ? $data['path'] : '/',
            $at,
            is_array($data['meta'] ?? null) ? $data['meta'] : [],
        );
    }
}
