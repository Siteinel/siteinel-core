<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

final class VerificationResult
{
    private function __construct(
        public readonly bool $valid,
        public readonly ?string $keyId,
        public readonly ?VerificationError $error,
    ) {}

    public static function ok(string $keyId): self
    {
        return new self(true, $keyId, null);
    }

    public static function fail(VerificationError $error, ?string $keyId = null): self
    {
        return new self(false, $keyId, $error);
    }
}
