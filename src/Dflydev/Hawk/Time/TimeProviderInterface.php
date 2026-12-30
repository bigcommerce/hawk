<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Time;

interface TimeProviderInterface
{
    public function createTimestamp(): int;
}
