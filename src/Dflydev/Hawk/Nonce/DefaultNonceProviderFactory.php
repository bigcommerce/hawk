<?php

namespace Dflydev\Hawk\Nonce;

use RandomLib\Factory;

class DefaultNonceProviderFactory
{
    public static function create(): NonceProviderInterface
    {
        $factory = new Factory;

        return new NonceProvider($factory->getLowStrengthGenerator());
    }
}
