<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Credentials;

class CallbackCredentialsProvider implements CredentialsProviderInterface
{
    /** @var callable(string): (CredentialsInterface|null) */
    private $callback;

    /**
     * @param callable(string): (CredentialsInterface|null) $callback
     */
    public function __construct(callable $callback)
    {
        $this->callback = $callback;
    }

    public function loadCredentialsById(string $id): ?CredentialsInterface
    {
        return ($this->callback)($id);
    }
}
