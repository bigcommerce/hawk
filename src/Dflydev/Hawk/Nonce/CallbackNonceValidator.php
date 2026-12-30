<?php

namespace Dflydev\Hawk\Nonce;

class CallbackNonceValidator implements NonceValidatorInterface
{
    private $callback;

    public function __construct(callable $callback)
    {
        $this->callback = $callback;
    }

    public function validateNonce(string $nonce, int|string $timestamp): bool
    {
        return (bool) call_user_func_array($this->callback, array($nonce, $timestamp));
    }
}
