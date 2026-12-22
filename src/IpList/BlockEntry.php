<?php

declare(strict_types=1);

namespace Siteinel\Core\IpList;

use Siteinel\Core\Ip\Cidr;

final class BlockEntry
{
    public function __construct(
        public readonly Cidr $cidr,
        public readonly float $confidence,
        public readonly string $category,
        public readonly bool $confirmed,
    ) {}

    /** A range listed because it belongs to an AI agent (`ai_crawler`, `ai_search`, `ai_assistant`), not for its behavior. */
    public function isAi(): bool
    {
        return str_starts_with($this->category, 'ai_');
    }

    /** @param  array<string, mixed>  $data */
    public static function fromArray(array $data): ?self
    {
        $cidr = is_string($data['cidr'] ?? null) ? Cidr::tryParse($data['cidr']) : null;
        $confidence = $data['confidence'] ?? null;
        if ($cidr === null || (! is_float($confidence) && ! is_int($confidence)) || $confidence < 0 || $confidence > 1) {
            return null;
        }

        return new self(
            $cidr,
            (float) $confidence,
            is_string($data['category'] ?? null) ? $data['category'] : 'unknown',
            ($data['confirmed'] ?? false) === true,
        );
    }

    /** @return array{cidr: string, confidence: float, category: string, confirmed: bool} */
    public function toArray(): array
    {
        return ['cidr' => $this->cidr->toString(), 'confidence' => $this->confidence, 'category' => $this->category, 'confirmed' => $this->confirmed];
    }
}
