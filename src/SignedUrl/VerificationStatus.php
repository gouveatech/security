<?php

declare(strict_types=1);

namespace GouveaTech\Security\SignedUrl;

/** Outcome of a signed URL check. Only Valid grants anything; the other cases are for logs and metrics. */
enum VerificationStatus: string
{
    case Valid = 'valid';
    /** Not a canonical URL, or the signature parameters are missing, repeated or malformed. */
    case Malformed = 'malformed';
    /** The key identifier is not in the keyring (unknown, or removed after rotation). */
    case UnknownKey = 'unknown_key';
    /** The URL was changed, or is checked for another method, purpose, tenant or host. */
    case InvalidSignature = 'invalid_signature';
    /** Authentic but past its expiry. */
    case Expired = 'expired';

    public function isValid(): bool
    {
        return $this === self::Valid;
    }
}
