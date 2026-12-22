<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

use InvalidArgumentException;

/**
 * Thin wrapper over libsodium (or WordPress's bundled sodium_compat). Keys and signatures are base64.
 */
final class Ed25519
{
    /** @return array{public: string, secret: string} */
    public static function generateKeyPair(): array
    {
        $pair = sodium_crypto_sign_keypair();

        return [
            'public' => base64_encode(sodium_crypto_sign_publickey($pair)),
            'secret' => base64_encode(sodium_crypto_sign_secretkey($pair)),
        ];
    }

    public static function sign(string $message, string $secretKeyB64): string
    {
        $secret = self::decode($secretKeyB64, SODIUM_CRYPTO_SIGN_SECRETKEYBYTES);

        return base64_encode(sodium_crypto_sign_detached($message, $secret));
    }

    public static function verify(string $message, string $signatureB64, string $publicKeyB64): bool
    {
        try {
            $public = self::decode($publicKeyB64, SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES);
            $signature = self::decode($signatureB64, SODIUM_CRYPTO_SIGN_BYTES);
        } catch (InvalidArgumentException) {
            return false;
        }

        return sodium_crypto_sign_verify_detached($signature, $message, $public);
    }

    /** @return non-empty-string */
    private static function decode(string $b64, int $length): string
    {
        $raw = base64_decode($b64, true);
        if ($raw === false || strlen($raw) !== $length || $raw === '') {
            throw new InvalidArgumentException('Invalid Ed25519 key or signature encoding.');
        }

        return $raw;
    }
}
