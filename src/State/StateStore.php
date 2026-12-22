<?php

declare(strict_types=1);

namespace Siteinel\Core\State;

/**
 * Small persistent key/value state the adapter provides (WP options, Laravel cache or DB).
 * Values are JSON-serializable arrays or scalars.
 */
interface StateStore
{
    public function get(string $key, mixed $default = null): mixed;

    public function set(string $key, mixed $value): void;

    public function forget(string $key): void;
}
