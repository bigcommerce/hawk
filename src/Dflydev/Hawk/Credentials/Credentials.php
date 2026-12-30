<?php

namespace Dflydev\Hawk\Credentials;

class Credentials implements CredentialsInterface
{
    private $key;
    private $algorithm;
    private $id;

    public function __construct(string $key, string $algorithm = 'sha256', ?string $id = null)
    {
        $this->key = $key;
        $this->algorithm = $algorithm;
        $this->id = $id;
    }

    public function id(): ?string
    {
        return $this->id;
    }

    public function key(): string
    {
        return $this->key;
    }

    public function algorithm(): string
    {
        return $this->algorithm;
    }
}
