<?php

declare(strict_types=1);

namespace GouveaTech\Security\Tests\Support;

use GouveaTech\Security\Clock\ClockInterface;

final class FixedClock implements ClockInterface
{
    public function __construct(public int $now = 1_800_000_000)
    {
    }

    public function now(): int
    {
        return $this->now;
    }

    public function advance(int $seconds): void
    {
        $this->now += $seconds;
    }
}
