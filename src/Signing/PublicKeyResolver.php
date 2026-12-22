<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

/**
 * Client side: the App public keys it currently trusts (current key, plus an announced key during overlap).
 */
interface PublicKeyResolver
{
    /** Base64 public key for the App key id, or null if not trusted. */
    public function publicKey(string $appKeyId): ?string;
}
