<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Credentials;

interface CredentialsProviderInterface
{
    /**
     * @return CredentialsInterface|null The credentials, or null when the id is unknown.
     */
    public function loadCredentialsById(string $id): ?CredentialsInterface;
}
