<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

final class ArrayPublicKeyResolver implements PublicKeyResolver
{
    /** @param  array<string, string>  $keys  app key id => base64 public key */
    public function __construct(private array $keys) {}

    public function publicKey(string $appKeyId): ?string
    {
        return $this->keys[$appKeyId] ?? null;
    }
}
