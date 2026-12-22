<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

final class ResolvedSecret
{
    /**
     * @param  bool  $retired  True once the successor was used and the overlap has passed.
     */
    public function __construct(
        public readonly string $keyId,
        public readonly string $secret,
        public readonly string $domain,
        public readonly bool $retired = false,
    ) {}
}
