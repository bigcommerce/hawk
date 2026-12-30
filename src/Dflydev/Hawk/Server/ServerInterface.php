<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Server;

use Dflydev\Hawk\Credentials\CredentialsInterface;
use Dflydev\Hawk\Crypto\Artifacts;
use Dflydev\Hawk\Header\Header;

interface ServerInterface
{
    /**
     * @throws UnauthorizedException
     */
    public function authenticate(
        string $method,
        string $host,
        int $port,
        string $resource,
        ?string $contentType = null,
        ?string $payload = null,
        Header|string|null $header = null
    ): Response;

    /**
     * @param array<string, mixed> $options
     */
    public function createHeader(CredentialsInterface $credentials, Artifacts $artifacts, array $options = []): Header;

    public function authenticatePayload(
        CredentialsInterface $credentials,
        string $payload,
        string $contentType,
        string $hash
    ): bool;

    /**
     * @throws UnauthorizedException
     */
    public function authenticateBewit(string $host, int $port, string $resource): Response;
}
