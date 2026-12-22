<?php

declare(strict_types=1);

namespace Siteinel\Core\Ip;

/**
 * Whose address a request has when nobody said which proxy is in front of the site.
 *
 * A proxy writes the visitor's address into a header, but so can any visitor. It is believed only when the
 * connection comes from where a visitor cannot be: Cloudflare's network, or the server's own. Any other
 * forwarded address is a claim. It is never used to judge the visitor, or a bot could pass for somebody
 * else. It only keeps visitors apart who may share the address of an unknown proxy.
 */
final class VisitorAddress
{
    /** https://www.cloudflare.com/ips/, 20 December 2026. A range missing here makes a header a claim. */
    private const CLOUDFLARE = [
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
        '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
    ];

    /** Where people come out who use Cloudflare's VPN, WARP. They could write the header themselves. */
    private const CLOUDFLARE_VPN = ['104.28.0.0/16'];

    private const INTERNAL = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '100.64.0.0/10', '169.254.0.0/16', '::1/128', 'fc00::/7', 'fe80::/10'];

    private function __construct(
        /** The address to judge the visitor by. */
        public readonly string $address,
        /** Another address that a header gives, from a sender we have no reason to believe. */
        public readonly ?string $claimed = null,
        /** The address comes from a header we believe, so the same proxy may tell more about the visitor. */
        public readonly bool $isProxied = false,
        /** The connection came through Cloudflare. */
        public readonly bool $viaCloudflare = false,
    ) {}

    /**
     * @param  string  $remote  Where the connection comes from (REMOTE_ADDR).
     * @param  mixed  $cloudflare  CF-Connecting-IP, as it came. Untrusted, like the next two.
     * @param  mixed  $forwardedFor  X-Forwarded-For
     * @param  mixed  $realIp  X-Real-IP
     * @param  list<string>  $trusted  Addresses and ranges of proxies that the owner named.
     */
    public static function detect(string $remote, mixed $cloudflare, mixed $forwardedFor, mixed $realIp, array $trusted = []): self
    {
        if ($cloudflare === null && $forwardedFor === null && $realIp === null) {
            return new self($remote); // Nearly every request of a site without a proxy.
        }
        $from = IpAddress::tryParse($remote);
        if ($from === null) {
            return new self($remote);
        }
        $cloudflare = self::parse($cloudflare);
        $realIp = self::parse($realIp);
        $hops = self::hops($forwardedFor);
        $proxies = [...self::INTERNAL, ...$trusted];

        $visitor = $from;
        $viaCloudflare = false;
        if (self::within($from, $proxies)) {
            foreach ($hops === [] ? [$realIp] : $hops as $hop) {
                if ($hop === null) {
                    break;
                }
                $visitor = $hop;
                if (! self::within($hop, $proxies)) {
                    break;
                }
            }
        }
        if ($cloudflare !== null && self::within($visitor, self::CLOUDFLARE) && ! self::within($visitor, self::CLOUDFLARE_VPN)) {
            $visitor = $cloudflare;
            $viaCloudflare = true;
        }
        if ($visitor->packed !== $from->packed) {
            return new self($visitor->toString(), null, true, $viaCloudflare);
        }

        // Some servers put the visitor's address in REMOTE_ADDR themselves and leave the header: no claim then.
        foreach ([$hops[0] ?? null, $cloudflare, $realIp] as $claim) {
            if ($claim !== null && $claim->packed !== $from->packed) {
                return new self($remote, $claim->toString());
            }
        }

        return new self($remote);
    }

    /**
     * The address in the one header that the owner chose.
     *
     * @param  mixed  $value  The header, as it came. Untrusted.
     * @param  list<string>  $trusted  Addresses and ranges of the proxy. Empty: the header is believed from everywhere.
     */
    public static function fromHeader(string $remote, mixed $value, array $trusted = []): self
    {
        $from = IpAddress::tryParse($remote);
        $visitor = null;
        foreach (self::hops($value) as $hop) {
            if ($hop === null) {
                break;
            }
            $visitor = $hop;
            if (! self::within($hop, $trusted)) {
                break;
            }
        }
        if ($visitor === null || $visitor->packed === $from?->packed) {
            return new self($remote);
        }

        return $trusted === [] || $from !== null && self::within($from, $trusted) ? new self($visitor->toString(), null, true) : new self($remote, $visitor->toString());
    }

    /**
     * Each proxy adds the address it was called from at the end. What stands before that may be made up.
     *
     * @return list<?IpAddress> The last one first.
     */
    private static function hops(mixed $value): array
    {
        return is_string($value) ? array_map(self::parse(...), array_reverse(explode(',', $value))) : [];
    }

    private static function parse(mixed $value): ?IpAddress
    {
        if (! is_string($value) || strlen($value) > 64) {
            return null;
        }

        // Some load balancers add the port: 192.0.2.1:443 or [2001:db8::1]:443.
        return IpAddress::tryParse((string) preg_replace('/^\s*(\d+(?:\.\d+){3}|\[[^\]]+\]):\d+\s*$/', '$1', $value));
    }

    /** @param  list<string>  $ranges */
    private static function within(IpAddress $address, array $ranges): bool
    {
        foreach ($ranges as $range) {
            if (Cidr::tryParse($range)?->contains($address)) {
                return true;
            }
        }

        return false;
    }
}
