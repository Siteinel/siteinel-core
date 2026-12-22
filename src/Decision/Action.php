<?php

declare(strict_types=1);

namespace Siteinel\Core\Decision;

enum Action: string
{
    /** Let the request through. */
    case Allow = 'allow';

    /** Let it through and run background behavior tracking. */
    case Track = 'track';

    /** Show a challenge before serving the page. */
    case Challenge = 'challenge';

    /** HTTP 403 (L4). */
    case Block = 'block';
}
