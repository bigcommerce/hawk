<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Client;

use Dflydev\Hawk\Crypto\Crypto;
use Dflydev\Hawk\Nonce\DefaultNonceProviderFactory;
use Dflydev\Hawk\Nonce\NonceProviderInterface;
use Dflydev\Hawk\Time\DefaultTimeProviderFactory;
use Dflydev\Hawk\Time\TimeProviderInterface;

/**
 * @phpstan-consistent-constructor
 */
class ClientBuilder
{
    private ?Crypto $crypto = null;
    private ?TimeProviderInterface $timeProvider = null;
    private ?NonceProviderInterface $nonceProvider = null;
    private int $localtimeOffset = 0;

    public function setCrypto(Crypto $crypto): static
    {
        $this->crypto = $crypto;

        return $this;
    }

    public function setTimeProvider(TimeProviderInterface $timeProvider): static
    {
        $this->timeProvider = $timeProvider;

        return $this;
    }

    public function setNonceProvider(NonceProviderInterface $nonceProvider): static
    {
        $this->nonceProvider = $nonceProvider;

        return $this;
    }

    public function setLocaltimeOffset(?int $localtimeOffset = null): static
    {
        $this->localtimeOffset = $localtimeOffset ?? 0;

        return $this;
    }

    public function build(): Client
    {
        return new Client(
            $this->crypto ?? new Crypto(),
            $this->timeProvider ?? DefaultTimeProviderFactory::create(),
            $this->nonceProvider ?? DefaultNonceProviderFactory::create(),
            $this->localtimeOffset
        );
    }

    public static function create(): static
    {
        return new static();
    }
}
