<?php

declare(strict_types=1);

namespace Siteinel\Core\Api;

use RuntimeException;

final class TransportException extends RuntimeException
{
    public function __construct(public readonly FailureType $type, string $message = '')
    {
        parent::__construct($message !== '' ? $message : $type->value);
    }
}
