<?php

declare(strict_types=1);

namespace Siteinel\Core\IpList;

enum ApplyOutcome: string
{
    case Applied = 'applied';
    case Stale = 'stale_version';
    case BadSignature = 'invalid_signature';
    case Invalid = 'invalid_request';
    case NeedsFullList = 'needs_full_list';
}
