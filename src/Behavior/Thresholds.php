<?php

declare(strict_types=1);

namespace Siteinel\Core\Behavior;

final class Thresholds
{
    public function __construct(
        public readonly int $burstRequests = 30,
        public readonly int $burstWindowSeconds = 10,
        public readonly int $breadthPaths = 60,
        public readonly int $breadthWindowSeconds = 60,
        public readonly int $assetRequests = 100,
        public readonly int $assetWindowSeconds = 60,
        /** Requests by tools (such as Go-http-client) within the breadth window. Lower than for people's browsers. */
        public readonly int $toolRequests = 20,
        /** Different tools within an hour. */
        public readonly int $toolKinds = 3,
    ) {}
}
