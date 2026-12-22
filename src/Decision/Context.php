<?php

declare(strict_types=1);

namespace Siteinel\Core\Decision;

use Siteinel\Core\AiAgent\PathRules;
use Siteinel\Core\Behavior\Suspicion;

/**
 * Per-request facts the adapter collects before asking for a decision.
 */
final class Context
{
    /**
     * @param  bool  $hasValidAllowToken  The visitor carries a valid, unexpired allow cookie from a passed challenge.
     * @param  bool  $pendingLocalChallenge  An earlier App call for this IP timed out, so L0 is due on this request.
     * @param  bool  $blockConfirmed  Site setting "block instead of challenge" for confirmed IPs.
     * @param  string  $requestUri  Path and query string of the request.
     * @param  list<string>  $aiDisallowedPaths  Site setting: URLs known AI agents may not use ({@see PathRules}). Empty turns the user-agent check off.
     * @param  list<string>  $aiAllowedPaths  Site setting: URLs open to AI agents, as exceptions to the above. The longer matching rule wins; a tie is allowed.
     * @param  bool  $blockSearchEngines  Site setting "block web search engines". Off by default; works on every plan.
     * @param  bool  $suspiciousBehavior  This visitor's behavior added up to a likely bot ({@see Suspicion}).
     * @param  string  $signatureAgent  The request's Signature-Agent header, if any.
     * @param  string  $requestMethod  HTTP method. Only a plain read of /robots.txt is open to everybody.
     * @param  string|null  $country  ISO code of the visitor's country, when it is known.
     * @param  list<string>  $blockedCountries  Site setting: countries that get 403. Counts on paid plans only.
     * @param  list<string>  $aliases  Other URLs for the content this request asks for, such as /wp-json/x for /?rest_route=/x. A URL rule that closes any of them closes the request; only when all are open is it open.
     */
    public function __construct(
        public readonly string $ip,
        public readonly string $userAgent = '',
        public readonly bool $hasValidAllowToken = false,
        public readonly bool $pendingLocalChallenge = false,
        public readonly bool $blockConfirmed = false,
        public readonly string $requestUri = '/',
        public readonly array $aiDisallowedPaths = [],
        public readonly array $aiAllowedPaths = [],
        public readonly bool $blockSearchEngines = false,
        public readonly bool $suspiciousBehavior = false,
        public readonly string $signatureAgent = '',
        public readonly string $requestMethod = 'GET',
        public readonly array $aliases = [],
        public readonly ?string $country = null,
        public readonly array $blockedCountries = [],
    ) {}
}
