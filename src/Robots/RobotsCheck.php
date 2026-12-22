<?php

declare(strict_types=1);

namespace Siteinel\Core\Robots;

use Siteinel\Core\Support\Utf8;

/**
 * Reads a robots.txt the way search engines do (RFC 9309), and says what is wrong with it or could be
 * better. It only reads: changing the file is up to the owner.
 */
final class RobotsCheck
{
    /** Google reads no further. */
    public const MAX_BYTES = 512000;

    private const FIELDS = ['user-agent', 'allow', 'disallow', 'sitemap', 'crawl-delay', 'host', 'clean-param', 'content-signal'];

    /** Words in a path that point to something nobody should find. A Disallow line tells everybody where it is. */
    private const SECRET = '~(^|[/._-])(backups?|private|secrets?|passwords?|credentials|confidential|internal|staging|phpmyadmin|adminer|\.env|\.git|\.svn|[^/]*\.sql|[^/]*\.bak|db[-_]?dump|wp-config)([/._-]|$)~i';

    /**
     * @param  string  $text  The robots.txt as it is served.
     * @param  list<string>  $aiAgents  Names of AI bots.
     * @param  list<string>  $aiClosed  Paths the owner closed to AI bots: they should find them closed in robots.txt as well.
     * @param  list<string>  $decoys  Paths of decoys that only a bot which ignores robots.txt should open.
     * @param  bool  $public  Whether the site wants to be in search engines.
     * @param  list<string>  $aiOpen  Paths the owner opened to AI bots: robots.txt should not tell them to stay away.
     * @return list<Finding> Problems first, in the order of the lines.
     */
    public static function check(string $text, array $aiAgents = [], array $aiClosed = [], array $decoys = [], bool $public = true, string $sitemap = '', array $aiOpen = []): array
    {
        $findings = [];
        if (strlen($text) > self::MAX_BYTES) {
            $findings[] = new Finding('too_big', Finding::PROBLEM);
            $text = substr($text, 0, self::MAX_BYTES);
        }
        /** @var list<array{agents: list<string>, rules: list<array{string, string}>}> $groups */
        $groups = [];
        $current = null;
        $agentLines = [];
        $sitemaps = 0;
        foreach (preg_split('/\r\n|\r|\n/', $text) ?: [] as $index => $raw) {
            $number = $index + 1;
            $line = trim(explode('#', $raw, 2)[0]);
            if ($line === '') {
                continue;
            }
            if (preg_match('/^([A-Za-z-]+)\s*:\s*(.*)$/', $line, $m) !== 1) {
                $findings[] = new Finding('unknown_line', Finding::PROBLEM, $number, Utf8::clean($line, 80));

                continue;
            }
            $field = strtolower($m[1]);
            $value = trim($m[2]);
            if (! in_array($field, self::FIELDS, true)) {
                $findings[] = new Finding('unknown_field', Finding::ADVICE, $number, $m[1]);

                continue;
            }
            if ($field === 'sitemap') {
                $sitemaps++;
                if (preg_match('~^https?://[^\s/]+~i', $value) !== 1) {
                    $findings[] = new Finding('sitemap_url', Finding::PROBLEM, $number, Utf8::clean($value, 80));
                }

                continue;
            }
            if ($field === 'user-agent') {
                // Lines of user-agent in a row share the rules that follow.
                if ($current === null || $groups[$current]['rules'] !== []) {
                    $groups[] = ['agents' => [], 'rules' => []];
                    $current = array_key_last($groups);
                }
                $agent = strtolower($value);
                if (isset($agentLines[$agent]) && $agentLines[$agent] !== $current) {
                    $findings[] = new Finding('repeated_agent', Finding::ADVICE, $number, $value);
                }
                $agentLines[$agent] = $current;
                $groups[$current]['agents'][] = $agent;

                continue;
            }
            if ($current === null) {
                $findings[] = new Finding('outside_group', Finding::PROBLEM, $number);

                continue;
            }
            if ($field === 'crawl-delay') {
                $findings[] = new Finding('crawl_delay', Finding::ADVICE, $number);

                continue;
            }
            if ($field !== 'allow' && $field !== 'disallow') {
                continue;
            }
            if ($value !== '' && ! str_starts_with($value, '/') && ! str_starts_with($value, '*')) {
                $findings[] = new Finding('relative_path', Finding::PROBLEM, $number, Utf8::clean($value, 80));
                $value = '/'.$value;
            }
            foreach ($groups[$current]['rules'] as [$otherField, $otherValue]) {
                if ($otherValue === $value && $otherField !== $field && $value !== '') {
                    $findings[] = new Finding('conflict', Finding::ADVICE, $number, $value);
                }
            }
            if ($field === 'disallow' && preg_match(self::SECRET, $value) === 1) {
                $findings[] = new Finding('reveals', Finding::ADVICE, $number, Utf8::clean($value, 80));
            }
            $groups[$current]['rules'][] = [$field, $value];
        }

        $everybody = self::rulesFor('*', $groups);
        if ($public && $everybody !== null && ! self::allowed('/', $everybody)) {
            $findings[] = new Finding('blocks_everything', Finding::PROBLEM);
        }
        if ($decoys !== []) {
            $open = array_values(array_filter($decoys, static fn (string $path): bool => self::allowed($path, $everybody ?? [])));
            if ($open !== []) {
                $findings[] = new Finding('decoys_open', Finding::PROBLEM, null, implode(' ', $open));
            }
        }
        if ($aiClosed !== []) {
            $open = [];
            foreach ($aiAgents as $agent) {
                $rules = self::rulesFor(strtolower($agent), $groups) ?? [];
                foreach ($aiClosed as $path) {
                    if (self::allowed(str_replace(['*', '$'], ['', ''], $path), $rules)) {
                        $open[] = $agent;
                        break;
                    }
                }
            }
            if ($open !== []) {
                $findings[] = new Finding('ai_open', Finding::ADVICE, null, implode(', ', $open));
            }
        }
        if ($aiOpen !== [] && $aiAgents !== []) {
            $closed = [];
            foreach ($aiOpen as $path) {
                $path = str_replace(['*', '$'], ['', ''], $path);
                foreach ($aiAgents as $agent) {
                    if (! self::allowed($path, self::rulesFor(strtolower($agent), $groups) ?? [])) {
                        $closed[] = $path;
                        break;
                    }
                }
            }
            if ($closed !== []) {
                $findings[] = new Finding('ai_closed', Finding::ADVICE, null, implode(' ', $closed));
            }
        }
        if ($sitemaps === 0 && $sitemap !== '') {
            $findings[] = new Finding('no_sitemap', Finding::ADVICE, null, $sitemap);
        }
        usort($findings, static fn (Finding $a, Finding $b): int => [$a->severity !== Finding::PROBLEM, $a->line ?? PHP_INT_MAX] <=> [$b->severity !== Finding::PROBLEM, $b->line ?? PHP_INT_MAX]);

        return $findings;
    }

    /**
     * The rules a bot follows: of the groups that name it, or else of the group for everybody. Null: no rules at all.
     *
     * @param  list<array{agents: list<string>, rules: list<array{string, string}>}>  $groups
     * @return list<array{string, string}>|null
     */
    private static function rulesFor(string $agent, array $groups): ?array
    {
        $named = null;
        $everybody = null;
        foreach ($groups as $group) {
            if ($agent !== '*' && in_array($agent, $group['agents'], true)) {
                $named = [...$named ?? [], ...$group['rules']];
            }
            if (in_array('*', $group['agents'], true)) {
                $everybody = [...$everybody ?? [], ...$group['rules']];
            }
        }

        return $named ?? $everybody;
    }

    /**
     * Whether a bot with these rules may read the path: the longest rule that matches wins, Allow on a tie.
     *
     * @param  list<array{string, string}>  $rules
     */
    public static function allowed(string $path, array $rules): bool
    {
        $best = -1;
        $allowed = true;
        foreach ($rules as [$field, $pattern]) {
            if ($pattern === '' || ! self::matches($pattern, $path)) {
                continue;
            }
            $length = strlen($pattern);
            if ($length > $best || $length === $best && $field === 'allow') {
                $best = $length;
                $allowed = $field === 'allow';
            }
        }

        return $allowed;
    }

    private static function matches(string $pattern, string $path): bool
    {
        $anchored = str_ends_with($pattern, '$');
        $regex = implode('.*', array_map(static fn (string $part): string => preg_quote($part, '~'), explode('*', $anchored ? substr($pattern, 0, -1) : $pattern)));

        return preg_match('~^'.$regex.($anchored ? '$' : '').'~', $path) === 1;
    }
}
