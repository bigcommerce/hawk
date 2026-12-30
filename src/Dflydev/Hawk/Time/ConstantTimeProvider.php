<?php

namespace Dflydev\Hawk\Time;

class ConstantTimeProvider implements TimeProviderInterface
{
    private $time;

    public function __construct(int $time)
    {
        $this->time = $time;
    }

    public function createTimestamp(): int
    {
        return $this->time;
    }
}
