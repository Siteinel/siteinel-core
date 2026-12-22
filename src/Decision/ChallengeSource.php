<?php

declare(strict_types=1);

namespace Siteinel\Core\Decision;

enum ChallengeSource: string
{
    /** Minted by the App (paid plans). Falls back to Local on timeout or error. */
    case App = 'app';

    /** The built-in L0 captcha. */
    case Local = 'local';
}
