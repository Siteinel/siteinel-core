<?php

declare(strict_types=1);

namespace Siteinel\Core\IpList;

use Siteinel\Core\Signing\ArtifactSigner;
use Siteinel\Core\Signing\PublicKeyResolver;

/**
 * Verifies and applies a signed IP list artifact (from a push or a pull) to the local store.
 */
final class IpListUpdater
{
    public function __construct(
        private ListStore $store,
        private PublicKeyResolver $keys,
    ) {}

    /** @param  array<string, mixed>  $artifact */
    public function apply(array $artifact): ApplyOutcome
    {
        if (! ArtifactSigner::verify($artifact, $this->keys)) {
            return ApplyOutcome::BadSignature;
        }

        $parsed = ArtifactParser::parse($artifact);
        if ($parsed === null) {
            return ApplyOutcome::Invalid;
        }

        $current = $this->current();
        // A plan change re-cuts the version the site already holds: same number, other scope, sent in full.
        $recut = $current !== null && $parsed['version'] === $current->version && ! $parsed['delta'] && $parsed['scope'] !== $current->scope;
        if ($current !== null && $parsed['version'] <= $current->version && ! $recut) {
            return ApplyOutcome::Stale;
        }

        if ($parsed['delta']) {
            // A delta only fits the exact list it was cut from: same base version, same scope.
            if ($current === null || $parsed['base_version'] !== $current->version || $parsed['scope'] !== $current->scope) {
                return ApplyOutcome::NeedsFullList;
            }
            $next = $current->withDelta($parsed['version'], $parsed['generated_at'], $parsed['block'], $parsed['remove'], $parsed['allow'], $parsed['policy'], $parsed['ai_agents'], $parsed['search_agents'], $parsed['challenge_agents']);
        } else {
            $next = new IpList($parsed['version'], $parsed['generated_at'], $parsed['scope'], $parsed['block'], $parsed['allow'] ?? [], $parsed['policy'] ?? Policy::defaults(), $parsed['ai_agents'] ?? [], $parsed['search_agents'] ?? [], $parsed['challenge_agents'] ?? []);
        }

        $this->store->save($next->toArray());

        return ApplyOutcome::Applied;
    }

    public function current(): ?IpList
    {
        $stored = $this->store->load();

        return $stored === null ? null : IpList::fromArray($stored);
    }
}
