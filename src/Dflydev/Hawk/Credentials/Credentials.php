<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Credentials;

class Credentials implements CredentialsInterface
{
    public function __construct(
        private readonly string $key,
        private readonly string $algorithm = 'sha256',
        private readonly ?string $id = null,
    ) {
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
