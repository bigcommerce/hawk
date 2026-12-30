<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Crypto;

class Artifacts
{
    /**
     * @param int|string $timestamp Kept exactly as received so that signatures verify against the sender's value.
     */
    public function __construct(
        private readonly string $method,
        private readonly string $host,
        private readonly int $port,
        private readonly string $resource,
        private readonly int|string $timestamp,
        private readonly string $nonce,
        private readonly ?string $ext = null,
        private readonly ?string $payload = null,
        private readonly ?string $contentType = null,
        private readonly ?string $hash = null,
        private readonly ?string $app = null,
        private readonly ?string $dlg = null,
    ) {
    }

    public function timestamp(): int|string
    {
        return $this->timestamp;
    }

    public function nonce(): string
    {
        return $this->nonce;
    }

    public function ext(): ?string
    {
        return $this->ext;
    }

    public function payload(): ?string
    {
        return $this->payload;
    }

    public function contentType(): ?string
    {
        return $this->contentType;
    }

    public function hash(): ?string
    {
        return $this->hash;
    }

    public function app(): ?string
    {
        return $this->app;
    }

    public function dlg(): ?string
    {
        return $this->dlg;
    }

    public function resource(): string
    {
        return $this->resource;
    }

    public function host(): string
    {
        return $this->host;
    }

    public function port(): int
    {
        return $this->port;
    }

    public function method(): string
    {
        return $this->method;
    }
}
