<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

/**
 * A new App public key, signed by the previous App key, so clients can walk the key chain forward.
 */
final class AppKeyAnnouncement
{
    public function __construct(
        public readonly string $keyId,
        public readonly string $publicKey,
        public readonly string $previousKeyId,
        public readonly string $signatureByPrevious,
    ) {}

    public static function create(string $keyId, string $publicKey, string $previousKeyId, string $previousSecretKeyB64): self
    {
        return new self($keyId, $publicKey, $previousKeyId, Ed25519::sign(self::message($keyId, $publicKey, $previousKeyId), $previousSecretKeyB64));
    }

    public function verifiedBy(string $previousPublicKeyB64): bool
    {
        return Ed25519::verify(self::message($this->keyId, $this->publicKey, $this->previousKeyId), $this->signatureByPrevious, $previousPublicKeyB64);
    }

    /** @return array{key_id: string, public_key: string, previous_key_id: string, signature_by_previous: string} */
    public function toArray(): array
    {
        return [
            'key_id' => $this->keyId,
            'public_key' => $this->publicKey,
            'previous_key_id' => $this->previousKeyId,
            'signature_by_previous' => $this->signatureByPrevious,
        ];
    }

    /** @param  array<string, mixed>  $data */
    public static function fromArray(array $data): ?self
    {
        foreach (['key_id', 'public_key', 'previous_key_id', 'signature_by_previous'] as $field) {
            if (! isset($data[$field]) || ! is_string($data[$field])) {
                return null;
            }
        }

        /** @var array{key_id: string, public_key: string, previous_key_id: string, signature_by_previous: string} $data */
        return new self($data['key_id'], $data['public_key'], $data['previous_key_id'], $data['signature_by_previous']);
    }

    private static function message(string $keyId, string $publicKey, string $previousKeyId): string
    {
        return "siteinel-app-key\n{$keyId}\n{$publicKey}\n{$previousKeyId}";
    }
}
