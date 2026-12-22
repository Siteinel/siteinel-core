<?php

declare(strict_types=1);

namespace Siteinel\Core\IpList;

use Siteinel\Core\Ip\Cidr;
use Siteinel\Core\Ip\CidrSet;
use Siteinel\Core\Ip\IpAddress;

/**
 * The merged local list a client queries on every request.
 */
final class IpList
{
    /** @var CidrSet<BlockEntry> */
    private CidrSet $block;

    /** @var CidrSet<AllowEntry> */
    private CidrSet $allow;

    /** @var array<string, BlockEntry> */
    private array $blockEntries = [];

    /** @var array<string, AllowEntry> */
    private array $allowEntries = [];

    /**
     * @param  list<BlockEntry>  $block
     * @param  list<AllowEntry>  $allow
     * @param  list<string>  $aiAgents  AI user-agent names delivered with the list, on top of the bundled catalog.
     * @param  list<string>  $searchAgents  Newer search-engine user-agent names (paid lists), added to the built-in ones for sites that block search engines.
     * @param  list<string>  $challengeAgents  User-agent names that always get a captcha, whatever their address.
     */
    public function __construct(
        public readonly int $version,
        public readonly string $generatedAt,
        public readonly string $scope,
        array $block,
        array $allow,
        public readonly Policy $policy,
        public readonly array $aiAgents = [],
        public readonly array $searchAgents = [],
        public readonly array $challengeAgents = [],
    ) {
        $this->block = new CidrSet;
        $this->allow = new CidrSet;
        foreach ($block as $entry) {
            $this->putBlock($entry);
        }
        foreach ($allow as $entry) {
            $this->putAllow($entry);
        }
    }

    public function matchBlock(string|IpAddress $ip): ?BlockEntry
    {
        $address = $ip instanceof IpAddress ? $ip : IpAddress::tryParse($ip);

        return $address === null ? null : $this->block->match($address);
    }

    public function matchAllow(string|IpAddress $ip): ?AllowEntry
    {
        $address = $ip instanceof IpAddress ? $ip : IpAddress::tryParse($ip);

        return $address === null ? null : $this->allow->match($address);
    }

    public function blockCount(): int
    {
        return $this->block->count();
    }

    public function allowCount(): int
    {
        return $this->allow->count();
    }

    /**
     * A new list with a delta applied.
     *
     * @param  list<BlockEntry>  $upserts
     * @param  list<Cidr>  $removals
     * @param  list<AllowEntry>|null  $allow  Replaces the allow list when given.
     * @param  list<string>|null  $aiAgents  Replaces the delivered agent names when given.
     * @param  list<string>|null  $searchAgents  Replaces the search-engine names when given.
     * @param  list<string>|null  $challengeAgents  Replaces the names to challenge when given.
     */
    public function withDelta(int $version, string $generatedAt, array $upserts, array $removals, ?array $allow, ?Policy $policy, ?array $aiAgents = null, ?array $searchAgents = null, ?array $challengeAgents = null): self
    {
        $block = $this->blockEntries;
        foreach ($removals as $cidr) {
            unset($block[$cidr->toString()]);
        }
        foreach ($upserts as $entry) {
            $block[$entry->cidr->toString()] = $entry;
        }

        return new self($version, $generatedAt, $this->scope, array_values($block), $allow ?? array_values($this->allowEntries), $policy ?? $this->policy, $aiAgents ?? $this->aiAgents, $searchAgents ?? $this->searchAgents, $challengeAgents ?? $this->challengeAgents);
    }

    /** @return array<string, mixed> Storage form (not signed: it was verified on receipt). */
    public function toArray(): array
    {
        return [
            'version' => $this->version,
            'generated_at' => $this->generatedAt,
            'scope' => $this->scope,
            'block' => array_values(array_map(static fn (BlockEntry $e): array => $e->toArray(), $this->blockEntries)),
            'allow' => array_values(array_map(static fn (AllowEntry $e): array => $e->toArray(), $this->allowEntries)),
            'policy' => $this->policy->toArray(),
            'ai_agents' => $this->aiAgents,
            'search_agents' => $this->searchAgents,
            'challenge_agents' => $this->challengeAgents,
        ];
    }

    /** @param  array<string, mixed>  $data */
    public static function fromArray(array $data): ?self
    {
        $parsed = ArtifactParser::parse($data);

        return $parsed === null ? null : new self(
            $parsed['version'],
            $parsed['generated_at'],
            $parsed['scope'],
            $parsed['block'],
            $parsed['allow'] ?? [],
            $parsed['policy'] ?? Policy::defaults(),
            $parsed['ai_agents'] ?? [],
            $parsed['search_agents'] ?? [],
            $parsed['challenge_agents'] ?? [],
        );
    }

    private function putBlock(BlockEntry $entry): void
    {
        $this->blockEntries[$entry->cidr->toString()] = $entry;
        $this->block->add($entry->cidr, $entry);
    }

    private function putAllow(AllowEntry $entry): void
    {
        $this->allowEntries[$entry->cidr->toString()] = $entry;
        $this->allow->add($entry->cidr, $entry);
    }
}
