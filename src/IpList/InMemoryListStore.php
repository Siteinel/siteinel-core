<?php

declare(strict_types=1);

namespace Siteinel\Core\IpList;

final class InMemoryListStore implements ListStore
{
    /** @param  array<string, mixed>|null  $list */
    public function __construct(private ?array $list = null) {}

    public function load(): ?array
    {
        return $this->list;
    }

    public function save(array $list): void
    {
        $this->list = $list;
    }
}
