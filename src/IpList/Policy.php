<?php

declare(strict_types=1);

namespace Siteinel\Core\IpList;

use InvalidArgumentException;
use Siteinel\Core\Behavior\Detection;

/**
 * Confidence cut-offs, and how behavior is judged when the App says so. Bundled defaults ship with each client release; a signed list may deliver newer ones.
 */
final class Policy
{
    public const DEFAULT_MID = 0.40;

    public const DEFAULT_HIGH = 0.70;

    public const DEFAULT_CONFIRMED = 0.95;

    public function __construct(
        public readonly int $version,
        public readonly float $mid,
        public readonly float $high,
        public readonly float $confirmed,
        public readonly ?Detection $detection = null,
    ) {
        if (! ($mid >= 0.0 && $mid <= $high && $high <= $confirmed && $confirmed <= 1.0)) {
            throw new InvalidArgumentException('Policy cut-offs must satisfy 0 <= mid <= high <= confirmed <= 1.');
        }
    }

    public static function defaults(): self
    {
        return new self(0, self::DEFAULT_MID, self::DEFAULT_HIGH, self::DEFAULT_CONFIRMED);
    }

    /** "Confirmed" needs both the score and the App's confirmed flag; otherwise it caps at High. */
    public function levelFor(float $confidence, bool $confirmed = false): SuspicionLevel
    {
        return match (true) {
            $confidence >= $this->confirmed && $confirmed => SuspicionLevel::Confirmed,
            $confidence >= $this->high => SuspicionLevel::High,
            $confidence >= $this->mid => SuspicionLevel::Mid,
            default => SuspicionLevel::Low,
        };
    }

    /** @param  array<string, mixed>  $data  `{version, cutoffs: {mid, high, confirmed}, detection?}`. Unusable detection values are left out, not fatal. */
    public static function fromArray(array $data): ?self
    {
        $cutoffs = $data['cutoffs'] ?? null;
        if (! is_int($data['version'] ?? null) || ! is_array($cutoffs)) {
            return null;
        }
        foreach (['mid', 'high', 'confirmed'] as $key) {
            if (! is_int($cutoffs[$key] ?? null) && ! is_float($cutoffs[$key] ?? null)) {
                return null;
            }
        }

        try {
            return new self($data['version'], (float) $cutoffs['mid'], (float) $cutoffs['high'], (float) $cutoffs['confirmed'], is_array($data['detection'] ?? null) ? Detection::fromArray($data['detection']) : null);
        } catch (InvalidArgumentException) {
            return null;
        }
    }

    public function detection(): Detection
    {
        return $this->detection ?? new Detection;
    }

    /** @return array{version: int, cutoffs: array{mid: float, high: float, confirmed: float}, detection?: array<string, mixed>} */
    public function toArray(): array
    {
        return ['version' => $this->version, 'cutoffs' => ['mid' => $this->mid, 'high' => $this->high, 'confirmed' => $this->confirmed]]
            + ($this->detection === null ? [] : ['detection' => $this->detection->toArray()]);
    }
}
