<?php

declare(strict_types=1);

namespace Siteinel\Core\IpList;

use Siteinel\Core\AiAgent\AiAgents;
use Siteinel\Core\Ip\Cidr;
use Siteinel\Core\SearchEngine\SearchAgents;

/**
 * Validates the v1 IP list artifact shape. Any invalid entry rejects the whole artifact.
 */
final class ArtifactParser
{
    /**
     * @param  array<string, mixed>  $data
     * @return array{version: int, generated_at: string, scope: string, delta: bool, base_version: int|null, block: list<BlockEntry>, remove: list<Cidr>, allow: list<AllowEntry>|null, policy: Policy|null, ai_agents: list<string>|null, search_agents: list<string>|null, challenge_agents: list<string>|null}|null
     */
    public static function parse(array $data): ?array
    {
        $version = $data['version'] ?? null;
        if (! is_int($version) || $version < 1 || ! is_string($data['generated_at'] ?? null)) {
            return null;
        }

        $scope = $data['scope'] ?? 'full';
        if (! in_array($scope, ['full', 'top_n', 'snapshot'], true)) {
            return null;
        }

        $blockRows = self::listOf($data, 'block');
        $removeRows = self::listOf($data, 'remove');
        $allowRows = self::listOf($data, 'allow');
        if ($blockRows === false || $removeRows === false || $allowRows === false) {
            return null;
        }

        $block = [];
        foreach ($blockRows ?? [] as $row) {
            $entry = is_array($row) ? BlockEntry::fromArray($row) : null;
            if ($entry === null) {
                return null;
            }
            $block[] = $entry;
        }

        $remove = [];
        foreach ($removeRows ?? [] as $row) {
            $cidr = is_string($row) ? Cidr::tryParse($row) : null;
            if ($cidr === null) {
                return null;
            }
            $remove[] = $cidr;
        }

        // Absent or null leaves the allow list as it is; a list (even empty) replaces it.
        $allow = null;
        if ($allowRows !== null) {
            $allow = [];
            foreach ($allowRows as $row) {
                $entry = is_array($row) ? AllowEntry::fromArray($row) : null;
                if ($entry === null) {
                    return null;
                }
                $allow[] = $entry;
            }
        }

        $policy = null;
        if (isset($data['policy'])) {
            $policy = is_array($data['policy']) ? Policy::fromArray($data['policy']) : null;
            if ($policy === null) {
                return null;
            }
        }

        // Unusable names are skipped, not fatal: one must never hold back the IP entries it came with.
        $agentRows = self::listOf($data, 'ai_agents');
        $searchRows = self::listOf($data, 'search_agents');
        $challengeRows = self::listOf($data, 'challenge_agents');
        if ($agentRows === false || $searchRows === false || $challengeRows === false) {
            return null;
        }
        $agents = $agentRows === null ? null : array_values(array_filter($agentRows, static fn (mixed $name): bool => is_string($name) && AiAgents::isUsableToken($name)));
        $searchAgents = $searchRows === null ? null : array_values(array_filter($searchRows, static fn (mixed $name): bool => is_string($name) && SearchAgents::isUsableToken($name)));

        $challengeAgents = $challengeRows === null ? null : array_values(array_filter($challengeRows, static fn (mixed $name): bool => is_string($name) && AiAgents::isUsableToken($name)));

        $baseVersion = $data['base_version'] ?? null;

        return [
            'version' => $version,
            'generated_at' => $data['generated_at'],
            'scope' => $scope,
            'delta' => ($data['delta'] ?? false) === true,
            'base_version' => is_int($baseVersion) ? $baseVersion : null,
            'block' => $block,
            'remove' => $remove,
            'allow' => $allow,
            'policy' => $policy,
            'ai_agents' => $agents,
            'search_agents' => $searchAgents,
            'challenge_agents' => $challengeAgents,
        ];
    }

    /**
     * Null when the key is absent or null, false when it holds anything but a list.
     *
     * @param  array<string, mixed>  $data
     * @return list<mixed>|false|null
     */
    private static function listOf(array $data, string $key): array|false|null
    {
        $value = $data[$key] ?? null;
        if ($value === null) {
            return null;
        }

        return is_array($value) && array_is_list($value) ? $value : false;
    }
}
