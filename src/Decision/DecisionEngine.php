<?php

declare(strict_types=1);

namespace Siteinel\Core\Decision;

use Siteinel\Core\AiAgent\AiAgents;
use Siteinel\Core\AiAgent\PathRules;
use Siteinel\Core\Ip\IpAddress;
use Siteinel\Core\IpList\IpList;
use Siteinel\Core\IpList\SuspicionLevel;
use Siteinel\Core\SearchEngine\SearchAgents;
use Siteinel\Core\SearchEngine\SearchEngineVerifier;
use Siteinel\Core\UserAgent\ProductTokens;

/**
 * Local-first decision for one request. Never calls the App; fails open.
 *
 * Order (user agent first, then IP, then behavior):
 *  1. Known AI user agent on a URL the site disallows for AI -> 403, whatever the IP
 *     (same for a search-engine user agent when the site blocks those)
 *  2. Unparseable IP              -> allow (fail open)
 *  3. Verified search engine      -> allow, unless the site blocks search engines
 *  4. Country the owner closed the site to (paid plans) -> 403, also after a passed challenge
 *  5. Valid allow token           -> allow (already passed a challenge)
 *  6. Local block list match      -> by level: low/mid track, high challenge, confirmed block or hard challenge
 *                                    (AI ranges are only tracked on URLs the site opened to AI)
 *     A user agent the list says to always challenge gets one, unless the address is confirmed
 *  7. Pending local challenge     -> L0 (an App call for this IP timed out earlier)
 *  8. Default                     -> allow (monitor for escalation on Guardian/Sentinel)
 */
final class DecisionEngine
{
    public function __construct(
        private Plan $plan,
        private SearchEngineVerifier $searchEngines = new SearchEngineVerifier,
    ) {}

    public function decide(Context $context, ?IpList $list): Decision
    {
        $aiAccess = self::aiAccess($context);
        if ($aiAccess === false && (AiAgents::matches($context->userAgent, $list->aiAgents ?? []) || AiAgents::signs($context->signatureAgent))) {
            return new Decision(Action::Block, 'ai_user_agent');
        }

        // robots.txt stays readable, so a search engine can still see its rules.
        $blockSearch = $context->blockSearchEngines && ! self::readsRobotsTxt($context);
        if ($blockSearch && SearchAgents::matches($context->userAgent, $list->searchAgents ?? [])) {
            return new Decision(Action::Block, 'search_engine_blocked');
        }

        $ip = IpAddress::tryParse($context->ip);
        if ($ip === null) {
            return new Decision(Action::Allow, 'invalid_ip');
        }

        if ($this->searchEngines->check($ip->toString(), $context->userAgent, $list)->verified) {
            return $blockSearch
                ? new Decision(Action::Block, 'search_engine_blocked')
                : new Decision(Action::Allow, 'search_engine');
        }

        if ($context->country !== null && in_array($context->country, $context->blockedCountries, true)) {
            return new Decision(Action::Block, 'country_blocked');
        }

        if ($context->hasValidAllowToken) {
            return new Decision(Action::Allow, 'allow_token');
        }

        $entry = $list?->matchBlock($ip);
        $level = $list !== null && $entry !== null ? $list->policy->levelFor($entry->confidence, $entry->confirmed) : null;
        if ($aiAccess !== true && $level !== SuspicionLevel::Confirmed && ProductTokens::contains($context->userAgent, $list->challengeAgents ?? [])) {
            return $this->plan->hasAppChallenge()
                ? new Decision(Action::Challenge, 'challenged_user_agent', $level, $entry?->confidence, ChallengeSource::App, 'medium')
                : new Decision(Action::Challenge, 'challenged_user_agent', $level, $entry?->confidence, ChallengeSource::Local, 'l0');
        }

        if ($context->suspiciousBehavior && $aiAccess !== true && ! in_array($level, [SuspicionLevel::High, SuspicionLevel::Confirmed], true)) {
            return $this->plan->hasAppChallenge()
                ? new Decision(Action::Challenge, 'behavior', $level, $entry?->confidence, ChallengeSource::App, 'medium')
                : new Decision(Action::Challenge, 'behavior', $level, $entry?->confidence, ChallengeSource::Local, 'l0');
        }
        if ($entry !== null) { // And so it has a level.
            // Judged by the listed range, not the user agent, so claiming to be an AI agent opens nothing.
            if ($aiAccess === true && $entry->isAi()) {
                return new Decision(Action::Track, 'ai_allowed_url', $level, $entry->confidence);
            }

            return match ($level) {
                SuspicionLevel::Low, SuspicionLevel::Mid => new Decision(Action::Track, 'listed_'.$level->value, $level, $entry->confidence),
                SuspicionLevel::High => $this->challenge('listed_high', $level, $entry->confidence, 'medium'),
                SuspicionLevel::Confirmed => $context->blockConfirmed
                    ? new Decision(Action::Block, 'listed_confirmed', $level, $entry->confidence)
                    : $this->challenge('listed_confirmed', $level, $entry->confidence, 'hard'),
            };
        }

        if ($context->pendingLocalChallenge) {
            return new Decision(Action::Challenge, 'app_timeout_fallback', null, null, ChallengeSource::Local, 'l0');
        }

        return new Decision(Action::Allow, 'not_listed', monitor: $this->plan->hasEscalation());
    }

    /** What the site says about AI on this URL: true open, false closed, null no rule. */
    public static function aiAccess(Context $context): ?bool
    {
        // robots.txt stays readable: crawlers may treat a 4xx there as "no rules, crawl everything".
        if (self::readsRobotsTxt($context)) {
            return true;
        }
        $open = new PathRules($context->aiAllowedPaths);
        $closed = new PathRules($context->aiDisallowedPaths);
        $access = true;
        foreach ([$context->requestUri, ...$context->aliases] as $uri) {
            $allowed = $open->longestMatch($uri);
            $disallowed = $closed->longestMatch($uri);
            if ($allowed < $disallowed) {
                return false;
            }
            if ($allowed === 0) {
                $access = null;
            }
        }

        return $access;
    }

    /**
     * Exactly /robots.txt, read without parameters. WordPress answers /robots.txt?rest_route=/wp/v2/posts,
     * or the same in a POST body, with the posts themselves.
     */
    private static function readsRobotsTxt(Context $context): bool
    {
        return $context->requestUri === '/robots.txt' && $context->aliases === [] && in_array(strtoupper($context->requestMethod), ['GET', 'HEAD'], true);
    }

    private function challenge(string $reason, SuspicionLevel $level, float $confidence, string $appLevel): Decision
    {
        return $this->plan->hasAppChallenge()
            ? new Decision(Action::Challenge, $reason, $level, $confidence, ChallengeSource::App, $appLevel)
            : new Decision(Action::Challenge, $reason, $level, $confidence, ChallengeSource::Local, 'l0');
    }
}
