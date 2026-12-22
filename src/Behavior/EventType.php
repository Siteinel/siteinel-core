<?php

declare(strict_types=1);

namespace Siteinel\Core\Behavior;

enum EventType: string
{
    case PageView = 'page_view';
    case PathBurst = 'path_burst';
    case AssetScrape = 'asset_scrape';
    case UaAnomaly = 'ua_anomaly';
    /** Several different tools came from one address within an hour. */
    case AgentMix = 'agent_mix';
    case HoneypotHit = 'honeypot_hit';
    /** Says it is a browser but does not send what that browser always sends. */
    case HeaderMismatch = 'header_mismatch';
    /** Reads page after page as a browser without ever running the page's script. */
    case NoScript = 'no_script';
    /** The page's script saw the browser being driven by software. */
    case Automation = 'automation';
    /** Refused because its user agent names an AI company. */
    case AiAgent = 'ai_agent';
    /** Refused because its address is confirmed on the list. Only counted: it is no new evidence. */
    case ListBlock = 'list_block';
    case ChallengeServed = 'challenge_served';
    case ChallengePass = 'challenge_pass';
    case ChallengeFail = 'challenge_fail';
    case ChallengeAbandon = 'challenge_abandon';
    case ChallengeRetry = 'challenge_retry';

    /** Signals that make an unlisted IP suspicious enough for the escalation check. */
    public function isSuspicious(): bool
    {
        return in_array($this, [self::PathBurst, self::AssetScrape, self::UaAnomaly, self::AgentMix, self::HoneypotHit, self::HeaderMismatch, self::NoScript, self::Automation, self::AiAgent, self::ChallengeFail], true);
    }
}
