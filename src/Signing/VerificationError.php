<?php

declare(strict_types=1);

namespace Siteinel\Core\Signing;

/**
 * Error codes match the contract's error table.
 */
enum VerificationError: string
{
    case MissingHeaders = 'invalid_signature.missing_headers';
    case StaleTimestamp = 'invalid_signature.stale_timestamp';
    case ReplayedNonce = 'invalid_signature.replayed_nonce';
    case UnknownKey = 'invalid_signature.unknown_key';
    case DomainMismatch = 'invalid_signature.domain_mismatch';
    case BadSignature = 'invalid_signature.bad_signature';
    case SecretRetired = 'secret_retired';

    /** The `error` value returned to the client. */
    public function apiCode(): string
    {
        return $this === self::SecretRetired ? 'secret_retired' : 'invalid_signature';
    }
}
