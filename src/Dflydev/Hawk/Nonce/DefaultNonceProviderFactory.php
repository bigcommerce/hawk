<?php

namespace Dflydev\Hawk\Nonce;

class DefaultNonceProviderFactory
{
    public static function create(): NonceProviderInterface
    {
        return new NonceProvider();
    }
}
