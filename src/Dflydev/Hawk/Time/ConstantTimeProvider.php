<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Time;

class ConstantTimeProvider implements TimeProviderInterface
{
    public function __construct(private readonly int $time)
    {
    }

    public function createTimestamp(): int
    {
        return $this->time;
    }
}
