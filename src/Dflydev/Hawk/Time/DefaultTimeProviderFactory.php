<?php

namespace Dflydev\Hawk\Time;

class DefaultTimeProviderFactory
{
    public static function create(): TimeProviderInterface
    {
        return new TimeProvider;
    }
}
