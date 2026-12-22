<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

/**
 * Signs and verifies JSON artifacts (IP list, policy) with Ed25519 over the canonical JSON
 * of everything except the `signature` field.
 */
final class ArtifactSigner
{
    public const SIGNATURE_FIELD = 'signature';

    public const KEY_FIELD = 'app_key_id';

    /**
     * @param  array<string, mixed>  $artifact
     * @return array<string, mixed>
     */
    public static function sign(array $artifact, string $appKeyId, string $secretKeyB64): array
    {
        unset($artifact[self::SIGNATURE_FIELD]);
        $artifact[self::KEY_FIELD] = $appKeyId;
        $artifact[self::SIGNATURE_FIELD] = Ed25519::sign(CanonicalJson::encode($artifact), $secretKeyB64);

        return $artifact;
    }

    /** @param  array<string, mixed>  $artifact */
    public static function verify(array $artifact, PublicKeyResolver $keys): bool
    {
        $signature = $artifact[self::SIGNATURE_FIELD] ?? null;
        $keyId = $artifact[self::KEY_FIELD] ?? null;
        if (! is_string($signature) || ! is_string($keyId)) {
            return false;
        }

        $publicKey = $keys->publicKey($keyId);
        if ($publicKey === null) {
            return false;
        }

        unset($artifact[self::SIGNATURE_FIELD]);

        return Ed25519::verify(CanonicalJson::encode($artifact), $signature, $publicKey);
    }
}
