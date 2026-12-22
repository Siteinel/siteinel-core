<?php

declare(strict_types=1);

namespace Siteinel\Core\Country;

use Siteinel\Core\Ip\VisitorAddress;

/**
 * The country of a visitor: what a proxy in front of the site says, or else the country file.
 *
 * Any visitor can send these headers. Cloudflare's counts only when the connection comes from Cloudflare.
 * Another one counts only when the owner named it and the visitor's address came from a proxy we believe.
 */
final class VisitorCountry
{
    /** Headers an owner can choose, besides one they type: CloudFront, Vercel. */
    public const HEADERS = ['cloudfront-viewer-country', 'x-vercel-ip-country'];

    /**
     * @param  mixed  $cloudflare  CF-IPCountry, as it came. Untrusted, like the next one.
     * @param  mixed  $named  The header the owner named.
     */
    public static function find(VisitorAddress $visitor, mixed $cloudflare, mixed $named, ?CountryFile $file): ?string
    {
        return ($visitor->isProxied ? Countries::code($named) : null)
            ?? ($visitor->viaCloudflare ? Countries::code($cloudflare) : null)
            ?? $file?->country($visitor->address);
    }
}
