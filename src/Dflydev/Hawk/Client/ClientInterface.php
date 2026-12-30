<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Client;

use Dflydev\Hawk\Credentials\CredentialsInterface;
use Dflydev\Hawk\Header\Header;

interface ClientInterface
{
    /**
     * @param array<string, mixed> $options
     */
    public function createRequest(
        CredentialsInterface $credentials,
        string|\Stringable $uri,
        string $method,
        array $options = []
    ): Request;

    /**
     * @param array<string, mixed> $options
     */
    public function authenticate(
        CredentialsInterface $credentials,
        Request $request,
        Header|string $header,
        array $options = []
    ): bool;

    /**
     * @param array<string, mixed> $options
     */
    public function createBewit(
        CredentialsInterface $credentials,
        string|\Stringable $uri,
        int $ttlSec,
        array $options = []
    ): string;
}
