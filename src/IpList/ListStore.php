<?php

declare(strict_types=1);

namespace Siteinel\Core\IpList;

/**
 * Adapter-supplied storage for the merged list (WP: option or uploads file; Laravel: cache or file).
 */
interface ListStore
{
    /** @return array<string, mixed>|null */
    public function load(): ?array;

    /** @param  array<string, mixed>  $list */
    public function save(array $list): void;
}
