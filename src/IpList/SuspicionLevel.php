<?php

declare(strict_types=1);

namespace Siteinel\Core\IpList;

enum SuspicionLevel: string
{
    case Low = 'low';
    case Mid = 'mid';
    case High = 'high';
    case Confirmed = 'confirmed';
}
