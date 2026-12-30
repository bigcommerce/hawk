<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Nonce;

class CallbackNonceValidator implements NonceValidatorInterface
{
    /** @var callable(string, int|string): mixed */
    private $callback;

    /**
     * @param callable(string, int|string): mixed $callback Returns truthy when the nonce is acceptable.
     */
    public function __construct(callable $callback)
    {
        $this->callback = $callback;
    }

    public function validateNonce(string $nonce, int|string $timestamp): bool
    {
        return (bool) ($this->callback)($nonce, $timestamp);
    }
}
