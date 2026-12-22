<?php

declare(strict_types=1);

namespace Siteinel\Core\AiAgent;

/**
 * A set of URL rules written like robots.txt Allow / Disallow values: a rule matches from the
 * start of the path, `*` matches anything and a final `$` marks the end.
 *
 * Unlike robots.txt, matching ignores letter case and path tricks (`//`, `/../`, `%2e`), because
 * these rules are enforced and must not be dodged by respelling a URL.
 */
final class PathRules
{
    /** The rule set that covers the whole site. */
    public const WHOLE_SITE = ['/'];

    /** @param  list<string>  $rules */
    public function __construct(private array $rules) {}

    /** @param  string  $requestUri  Path with an optional query string, as in REQUEST_URI. */
    public function matches(string $requestUri): bool
    {
        return $this->longestMatch($requestUri) > 0;
    }

    /** Length of the longest rule that matches, 0 for none. The longer (more specific) rule wins, as in robots.txt. */
    public function longestMatch(string $requestUri): int
    {
        $longest = 0;
        [$path, $query] = self::split($requestUri);

        foreach ($this->rules as $rule) {
            $rule = strtolower(trim($rule));
            if ($rule === '') {
                continue;
            }
            // Path alone first, so `/page$` cannot be dodged by adding a query string.
            if (self::matchesRule($rule, $path) || ($query !== '' && self::matchesRule($rule, $path.'?'.$query))) {
                $longest = max($longest, strlen($rule));
            }
        }

        return $longest;
    }

    /** The decoded, lower-case path with duplicate slashes and dot segments resolved. */
    public static function normalizePath(string $requestUri): string
    {
        return self::split($requestUri)[0];
    }

    /** @return array{string, string} */
    private static function split(string $requestUri): array
    {
        // Split by hand: parse_url() fails on `//x` and similar URLs that servers accept.
        $uri = (string) preg_replace('~^https?://[^/?#]*~i', '', explode('#', $requestUri, 2)[0]);
        $parts = explode('?', $uri, 2);

        $segments = [];
        $raw = explode('/', strtolower(rawurldecode($parts[0])));
        foreach ($raw as $segment) {
            if ($segment === '..') {
                array_pop($segments);
            } elseif ($segment !== '' && $segment !== '.') {
                $segments[] = $segment;
            }
        }
        $trailingSlash = $segments !== [] && in_array(end($raw), ['', '.', '..'], true);

        return ['/'.implode('/', $segments).($trailingSlash ? '/' : ''), strtolower(rawurldecode($parts[1] ?? ''))];
    }

    /** Plain string search rather than a regex, so a rule full of wildcards stays cheap. */
    private static function matchesRule(string $rule, string $subject): bool
    {
        $anchored = str_ends_with($rule, '$');
        $parts = explode('*', $anchored ? substr($rule, 0, -1) : $rule);
        $first = array_shift($parts);
        if (! str_starts_with($subject, $first)) {
            return false;
        }
        $offset = strlen($first);
        if ($parts === []) {
            return ! $anchored || $offset === strlen($subject);
        }

        $last = $anchored ? array_pop($parts) : '';
        foreach ($parts as $part) {
            $found = strpos($subject, $part, $offset);
            if ($found === false) {
                return false;
            }
            $offset = $found + strlen($part);
        }

        return strlen($subject) - strlen($last) >= $offset && str_ends_with($subject, $last);
    }
}
