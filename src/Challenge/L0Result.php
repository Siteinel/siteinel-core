<?php

declare(strict_types=1);

namespace Siteinel\Core\Challenge;

use Siteinel\Core\Behavior\EventType;

final class L0Result
{
    public function __construct(
        public readonly bool $passed,
        public readonly string $reason,
        public readonly ?string $allowToken = null,
    ) {}

    /** The behavior event to report for this outcome. */
    public function eventType(): EventType
    {
        return $this->passed ? EventType::ChallengePass : EventType::ChallengeFail;
    }
}
