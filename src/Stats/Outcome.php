<?php

declare(strict_types=1);

namespace Siteinel\Core\Stats;

use Siteinel\Core\Decision\Action;
use Siteinel\Core\Decision\Decision;

/**
 * What became of a request for a page. Each request has exactly one, so together they are all requests.
 * Answers to a captcha and reports of the page script are no requests for a page, and are not counted.
 */
enum Outcome: string
{
    case Passed = 'passed';

    /** Let through because the visitor solved a captcha before. */
    case PassedCaptcha = 'passed_captcha';

    /** Got a captcha instead of the page. */
    case Challenged = 'challenged';

    /** Names an AI company. */
    case BlockedAi = 'blocked_ai';

    /** A search engine, on a site whose owner blocks them. */
    case BlockedSearch = 'blocked_search';

    /** A confirmed bot, on the list or by a check of the App. */
    case BlockedBot = 'blocked_bot';

    case BlockedCountry = 'blocked_country';

    /** Too many wrong captchas. */
    case BlockedCaptchas = 'blocked_captchas';

    public static function of(Decision $decision): self
    {
        return match ($decision->action) {
            Action::Allow, Action::Track => $decision->reason === 'allow_token' ? self::PassedCaptcha : self::Passed,
            Action::Challenge => self::Challenged,
            Action::Block => match ($decision->reason) {
                'ai_user_agent' => self::BlockedAi,
                'search_engine_blocked' => self::BlockedSearch,
                'country_blocked' => self::BlockedCountry,
                'failed_captchas' => self::BlockedCaptchas,
                default => self::BlockedBot,
            },
        };
    }

    public function isBlocked(): bool
    {
        return str_starts_with($this->value, 'blocked_');
    }
}
