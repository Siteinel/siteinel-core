<?php

declare(strict_types=1);

namespace Siteinel\Core\Decision;

use Siteinel\Core\IpList\SuspicionLevel;

final class Decision
{
    /**
     * @param  string|null  $challengeLevel  `light` / `medium` / `hard` requested from the App, or `l0` locally.
     * @param  bool  $monitor  Watch request behavior for an escalation check (Guardian/Sentinel, unlisted IPs).
     */
    public function __construct(
        public readonly Action $action,
        public readonly string $reason,
        public readonly ?SuspicionLevel $level = null,
        public readonly ?float $confidence = null,
        public readonly ?ChallengeSource $challengeSource = null,
        public readonly ?string $challengeLevel = null,
        public readonly bool $monitor = false,
    ) {}

    public function isBlocking(): bool
    {
        return $this->action === Action::Challenge || $this->action === Action::Block;
    }
}
