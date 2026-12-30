<?php

namespace Dflydev\Hawk\Credentials;

class CallbackCredentialsProvider implements CredentialsProviderInterface
{
    private $callback;

    public function __construct(callable $callback)
    {
        $this->callback = $callback;
    }

    public function loadCredentialsById(string $id): ?CredentialsInterface
    {
        return call_user_func($this->callback, $id);
    }
}
