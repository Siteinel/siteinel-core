<?php

declare(strict_types=1);

namespace Siteinel\Core\Api;

use Siteinel\Core\State\StateStore;

/**
 * The client's current secret (id + secret). Rotation replaces it as soon as the App hands out the next one.
 */
final class Credentials
{
    private const KEY = 'siteinel.credentials';

    public function __construct(private StateStore $state) {}

    /** @return array{id: string, secret: string}|null */
    public function current(): ?array
    {
        $value = $this->state->get(self::KEY);
        if (! is_array($value) || ! is_string($value['id'] ?? null) || ! is_string($value['secret'] ?? null)) {
            return null;
        }

        return ['id' => $value['id'], 'secret' => $value['secret']];
    }

    public function store(string $id, string $secret): void
    {
        $this->state->set(self::KEY, ['id' => $id, 'secret' => $secret]);
    }

    public function clear(): void
    {
        $this->state->forget(self::KEY);
    }
}
