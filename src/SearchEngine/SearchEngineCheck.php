<?php

declare(strict_types=1);

namespace Siteinel\Core\SearchEngine;

final class SearchEngineCheck
{
    private function __construct(
        public readonly bool $verified,
        public readonly ?string $operator,
        public readonly string $method,
    ) {}

    public static function allowList(string $operator): self
    {
        return new self(true, $operator, 'allow_list');
    }

    public static function reverseDns(string $operator): self
    {
        return new self(true, $operator, 'reverse_dns');
    }

    public static function notVerified(?string $claimedOperator): self
    {
        return new self(false, $claimedOperator, 'none');
    }
}
