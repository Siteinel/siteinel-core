<?php

declare(strict_types=1);

namespace Siteinel\Core\Behavior;

final class InMemoryCounterStore implements CounterStore
{
    /** @var array<string, list<int>> */
    private array $hits = [];

    /** @var array<string, array<string, int>> */
    private array $values = [];

    public function hit(string $ip, string $bucket, int $windowSeconds, int $now): int
    {
        $key = $ip.'|'.$bucket;
        $hits = array_values(array_filter($this->hits[$key] ?? [], static fn (int $t): bool => $t > $now - $windowSeconds));
        $hits[] = $now;
        $this->hits[$key] = $hits;

        return count($hits);
    }

    public function count(string $ip, string $bucket, int $windowSeconds, int $now): int
    {
        return count(array_filter($this->hits[$ip.'|'.$bucket] ?? [], static fn (int $t): bool => $t > $now - $windowSeconds));
    }

    public function distinct(string $ip, string $bucket, string $value, int $windowSeconds, int $now): int
    {
        $key = $ip.'|'.$bucket;
        $values = array_filter($this->values[$key] ?? [], static fn (int $t): bool => $t > $now - $windowSeconds);
        $values[$value] = $now;
        $this->values[$key] = $values;

        return count($values);
    }
}
