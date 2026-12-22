<?php

declare(strict_types=1);

namespace Siteinel\Core\Decision;

/**
 * Plans and what each one entitles on the client (Pricing-Worksheet.md, Entitlements).
 */
enum Plan: string
{
    case NoAccount = 'no_account';
    case FreeAccount = 'free_account';
    case Scout = 'scout';
    case Guardian = 'guardian';
    case Sentinel = 'sentinel';

    /** App-minted challenges for listed high-suspicion IPs. */
    public function hasAppChallenge(): bool
    {
        return in_array($this, [self::Scout, self::Guardian, self::Sentinel], true);
    }

    /** Behavior escalation ip-check for unlisted suspicious IPs. */
    public function hasEscalation(): bool
    {
        return in_array($this, [self::Guardian, self::Sentinel], true);
    }

    /** The App's file with the countries of addresses. Blocking by a country that a CDN sends needs no plan. */
    public function hasCountryFile(): bool
    {
        return $this->hasAppChallenge();
    }

    public function canCallApi(): bool
    {
        return $this !== self::NoAccount;
    }

    public function reportsBehavior(): bool
    {
        return $this !== self::NoAccount;
    }

    /** Free accounts batch reports once a day; paid plans report as events happen. */
    public function batchesReportsDaily(): bool
    {
        return $this === self::FreeAccount;
    }
}
