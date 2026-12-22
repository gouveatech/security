<?php

declare(strict_types=1);

namespace GouveaTech\Security\Clock;

/** Source of the current Unix time in seconds; inject a fixed clock in tests. */
interface ClockInterface
{
    public function now(): int;
}
