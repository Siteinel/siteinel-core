<?php

declare(strict_types=1);

namespace Siteinel\Core\Clock;

interface Clock
{
    /** Current Unix time in seconds. */
    public function now(): int;
}
