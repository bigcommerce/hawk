<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Nonce;

class DefaultNonceProviderFactory
{
    public static function create(): NonceProviderInterface
    {
        return new NonceProvider();
    }
}
