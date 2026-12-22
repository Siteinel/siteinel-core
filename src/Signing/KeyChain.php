<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

/**
 * Client side: walks App key announcements forward from the last trusted key.
 */
final class KeyChain
{
    /**
     * @param  list<AppKeyAnnouncement>  $announcements  Oldest first.
     * @return array<string, string>|null Trusted keys (id => public key) after the walk, or null if the chain breaks.
     */
    public static function walk(string $trustedKeyId, string $trustedPublicKey, array $announcements): ?array
    {
        $trusted = [$trustedKeyId => $trustedPublicKey];
        $currentId = $trustedKeyId;

        foreach ($announcements as $announcement) {
            if ($announcement->previousKeyId !== $currentId || ! $announcement->verifiedBy($trusted[$currentId])) {
                return null;
            }

            $trusted[$announcement->keyId] = $announcement->publicKey;
            $currentId = $announcement->keyId;
        }

        return $trusted;
    }
}
