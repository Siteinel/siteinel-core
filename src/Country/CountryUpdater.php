<?php

declare(strict_types=1);

namespace Siteinel\Core\Country;

use Siteinel\Core\Signing\ArtifactSigner;
use Siteinel\Core\Signing\PublicKeyResolver;

/** The country file on its way from the App to a site: signed, compressed and in JSON. */
final class CountryUpdater
{
    /** Several times what the whole internet takes today. */
    private const MAX_BYTES = 32 * 1024 * 1024;

    /** @return array{version: string, data: string} To be signed with ArtifactSigner. */
    public static function pack(string $file, string $version): array
    {
        return ['version' => $version, 'data' => base64_encode((string) gzencode($file, 9))];
    }

    /**
     * Check what the App sent and put it in place of the file at $path.
     *
     * @param  array<string, mixed>  $artifact
     * @return bool False when it is not from the App, damaged, or cannot be stored. The old file then stays.
     */
    public static function apply(array $artifact, PublicKeyResolver $keys, string $path): bool
    {
        if (! is_string($artifact['data'] ?? null) || ! ArtifactSigner::verify($artifact, $keys)) {
            return false;
        }
        $file = @gzdecode((string) base64_decode($artifact['data'], true), self::MAX_BYTES);
        $temporary = $path.'.'.bin2hex(random_bytes(4)).'.tmp';
        if ($file === false || $file === '' || @file_put_contents($temporary, $file) !== strlen($file)) {
            @unlink($temporary);

            return false;
        }
        if (CountryFile::open($temporary)?->version !== ($artifact['version'] ?? null) || ! @rename($temporary, $path)) {
            @unlink($temporary);

            return false;
        }

        return true;
    }
}
