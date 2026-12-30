<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Nonce;

interface NonceValidatorInterface
{
    public function validateNonce(string $nonce, int|string $timestamp): bool;
}
