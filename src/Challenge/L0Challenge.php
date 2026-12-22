<?php

declare(strict_types=1);

namespace Siteinel\Core\Challenge;

/**
 * One issued L0 challenge: what to render plus the stateless signed token. The prompt and options are
 * plain text for the renderer to draw; only `values` and the token may appear in the page.
 */
final class L0Challenge
{
    /**
     * @param  list<string>  $options
     * @param  list<string>  $values  What each option's button sends.
     * @param  string|null  $sound  WAV file, for the sound challenge.
     */
    public function __construct(
        public readonly string $kind,
        public readonly string $prompt,
        public readonly array $options,
        public readonly string $token,
        public readonly array $values = [],
        public readonly ?string $sound = null,
    ) {}
}
