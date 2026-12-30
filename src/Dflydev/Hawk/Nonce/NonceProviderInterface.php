<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Nonce;

interface NonceProviderInterface
{
    public function createNonce(): string;
}
