<?php

declare(strict_types=1);

namespace Siteinel\Core\IpList;

use Siteinel\Core\Ip\Cidr;

/**
 * A verified allow range, e.g. a search engine's published crawler range.
 */
final class AllowEntry
{
    public function __construct(
        public readonly Cidr $cidr,
        public readonly string $category,
        public readonly string $operator,
    ) {}

    /** @param  array<string, mixed>  $data */
    public static function fromArray(array $data): ?self
    {
        $cidr = is_string($data['cidr'] ?? null) ? Cidr::tryParse($data['cidr']) : null;
        // No default category: the search-engine allow path trusts the category, so it must be explicit.
        $category = $data['category'] ?? null;
        if ($cidr === null || ! is_string($category) || $category === '') {
            return null;
        }

        return new self(
            $cidr,
            $category,
            is_string($data['operator'] ?? null) ? $data['operator'] : 'unknown',
        );
    }

    /** @return array{cidr: string, category: string, operator: string} */
    public function toArray(): array
    {
        return ['cidr' => $this->cidr->toString(), 'category' => $this->category, 'operator' => $this->operator];
    }
}
