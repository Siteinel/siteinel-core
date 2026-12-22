<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

/**
 * App side: look up a client secret by its id (api_secrets.id).
 */
interface SecretResolver
{
    public function resolve(string $keyId): ?ResolvedSecret;
}
