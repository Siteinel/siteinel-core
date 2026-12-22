<?php

declare(strict_types=1);

namespace Siteinel\Core\Behavior;

/**
 * Signals from visitors that claim to be a web browser: an agent can copy a browser's user agent and
 * come from an unlisted address, but it also has to behave like that browser. Visitors that name
 * themselves as a bot or tool are not judged here.
 */
final class BrowserSignals
{
    private const PAGES_WINDOW = 600;

    /** The script reports again after 10 minutes (30 in older clients), on the next page. */
    private const SCRIPT_WINDOW = 2400;

    private const REPEAT_AFTER = 3600;

    /** Numbers the page's script may report, with their highest accepted value. */
    private const REPORT_FIELDS = ['webdriver' => 1, 'globals' => 20, 'headless' => 5, 'jumps' => 1000, 'idle' => 1000];

    public function __construct(private CounterStore $counters, private Detection $detection = new Detection) {}

    public static function claimsBrowser(string $userAgent): bool
    {
        return preg_match('~^Mozilla/5\.0 .*(?:Chrome/|Firefox/|Safari/)~', $userAgent) === 1
            && preg_match('~bot|crawl|spider|compatible;|https?://|preview|monitor|lighthouse~i', $userAgent) !== 1;
    }

    /**
     * A browser opening a page: not a file, an API call, a feed or a background request.
     *
     * @param  array<string, mixed>  $server  $_SERVER
     */
    public static function isPageRequest(array $server): bool
    {
        $uri = is_string($server['REQUEST_URI'] ?? null) ? $server['REQUEST_URI'] : '/';
        $path = explode('?', $uri, 2)[0];
        $destination = $server['HTTP_SEC_FETCH_DEST'] ?? 'document';

        return ($server['REQUEST_METHOD'] ?? 'GET') === 'GET'
            && $destination === 'document'
            && ! isset($server['HTTP_SEC_PURPOSE']) && ! isset($server['HTTP_PURPOSE']) && ! isset($server['HTTP_X_REQUESTED_WITH'])
            && preg_match('~/(?:wp-json|feed|wp-admin|api)(?:/|$)|\.(?!html?$|php$)[a-z0-9]{1,5}$~i', $path) !== 1
            && ! str_contains($uri, 'rest_route=') && preg_match('~[?&]feed=~', $uri) !== 1;
    }

    /**
     * True when a page made the browser load this (an image, a frame, a request from another site). That
     * says something about the page, not about the visitor: any site could do it to its own readers.
     * Opening a page counts as the visitor's doing, wherever the link was.
     *
     * @param  array<string, mixed>  $server  $_SERVER
     */
    public static function isLoadedByPage(array $server): bool
    {
        $destination = $server['HTTP_SEC_FETCH_DEST'] ?? 'document';

        return $destination !== 'document'
            && ($destination !== 'empty' || in_array($server['HTTP_SEC_FETCH_SITE'] ?? '', ['cross-site', 'same-site'], true));
    }

    /**
     * True when a link or a page led here, rather than the visitor asking for this address. Nobody may be
     * flagged for a decoy that somebody else put in front of them.
     *
     * @param  array<string, mixed>  $server  $_SERVER
     */
    public static function isLedByPage(array $server): bool
    {
        $site = $server['HTTP_SEC_FETCH_SITE'] ?? 'none';

        return $site !== 'none' && ! ($site === 'same-origin' && ($server['HTTP_SEC_FETCH_DEST'] ?? '') === 'empty');
    }

    /**
     * True when a page request lacks headers the browser it claims to be always sends.
     *
     * @param  array<string, mixed>  $server  $_SERVER
     */
    public static function headersMismatch(array $server): bool
    {
        $userAgent = is_string($server['HTTP_USER_AGENT'] ?? null) ? $server['HTTP_USER_AGENT'] : '';
        if (! self::claimsBrowser($userAgent) || ! self::isPageRequest($server)) {
            return false;
        }
        if (($server['HTTP_ACCEPT_LANGUAGE'] ?? '') === '') {
            return true;
        }
        // Chrome sends these on every https request; over plain http it does not.
        $https = ! in_array(strtolower((string) (is_scalar($server['HTTPS'] ?? null) ? $server['HTTPS'] : '')), ['', 'off'], true);

        return $https && preg_match('~Chrome/(\d+)~', $userAgent, $m) === 1 && (int) $m[1] >= 90 && ! isset($server['HTTP_SEC_FETCH_MODE']);
    }

    /**
     * Judge one request the site is about to answer.
     *
     * @param  array<string, mixed>  $server  $_SERVER
     * @param  bool  $scriptOnPage  The site adds the script to its pages, so not hearing from it means something.
     * @return list<Event>
     */
    public function observe(string $ip, array $server, int $now, bool $scriptOnPage): array
    {
        $userAgent = is_string($server['HTTP_USER_AGENT'] ?? null) ? $server['HTTP_USER_AGENT'] : '';
        $path = is_string($server['REQUEST_URI'] ?? null) ? $server['REQUEST_URI'] : '/';
        if (! self::claimsBrowser($userAgent) || ! self::isPageRequest($server)) {
            return [];
        }
        $events = [];
        if (self::headersMismatch($server) && $this->first($ip, 'header_mismatch', $now)) {
            $events[] = Event::make(EventType::HeaderMismatch, $ip, $userAgent, $path, $now);
        }
        if ($scriptOnPage) {
            $pages = $this->counters->hit($ip, 'pages', self::PAGES_WINDOW, $now);
            if ($pages >= $this->detection->pagesWithoutScript && $this->counters->count($ip, 'script', self::SCRIPT_WINDOW, $now) === 0 && $this->first($ip, 'no_script', $now)) {
                $events[] = Event::make(EventType::NoScript, $ip, $userAgent, $path, $now, ['count' => $pages, 'window_s' => self::PAGES_WINDOW]);
            }
        }

        return array_values(array_filter($events));
    }

    /**
     * Take the page script's report. Only these numbers are read; anything else is ignored. A visitor
     * can lie here, so a clean report proves nothing more than that some script ran.
     *
     * @param  array<array-key, mixed>  $report
     */
    public function report(string $ip, string $userAgent, string $path, array $report, int $now): ?Event
    {
        $this->counters->hit($ip, 'script', self::SCRIPT_WINDOW, $now);
        $meta = [];
        foreach (self::REPORT_FIELDS as $field => $max) {
            $value = $report[$field] ?? null;
            if (is_int($value) || (is_string($value) && preg_match('/^\d{1,6}$/', $value) === 1)) {
                $meta[$field] = min($max, max(0, (int) $value));
            }
        }
        $driven = ($meta['webdriver'] ?? 0) > 0 || ($meta['globals'] ?? 0) > 0 || ($meta['headless'] ?? 0) > 0 || ($meta['jumps'] ?? 0) >= $this->detection->pointerJumps || ($meta['idle'] ?? 0) >= $this->detection->idlePages;

        return $driven && $this->first($ip, 'automation', $now)
            ? Event::make(EventType::Automation, $ip, $userAgent, $path, $now, array_filter($meta))
            : null;
    }

    private function first(string $ip, string $signal, int $now): bool
    {
        return $this->counters->hit($ip, 'fired:'.$signal.':'.intdiv($now, self::REPEAT_AFTER), self::REPEAT_AFTER, $now) === 1;
    }
}
