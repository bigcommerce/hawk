<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Server;

use Dflydev\Hawk\Credentials\CredentialsInterface;
use Dflydev\Hawk\Credentials\CredentialsProviderInterface;
use Dflydev\Hawk\Crypto\Crypto;
use Dflydev\Hawk\Nonce\NonceValidatorInterface;
use Dflydev\Hawk\Time\DefaultTimeProviderFactory;
use Dflydev\Hawk\Time\TimeProviderInterface;

/**
 * @phpstan-consistent-constructor
 */
class ServerBuilder
{
    private const int DEFAULT_TIMESTAMP_SKEW_SEC = 60;

    private ?Crypto $crypto = null;
    private ?TimeProviderInterface $timeProvider = null;
    /** @var NonceValidatorInterface|callable(string, int|string): mixed|null */
    private $nonceValidator = null;
    private ?int $timestampSkewSec = null;
    private ?int $localtimeOffsetSec = null;
    /** @var CredentialsProviderInterface|callable(string): (CredentialsInterface|null) */
    private $credentialsProvider;

    /**
     * @param CredentialsProviderInterface|callable(string): (CredentialsInterface|null) $credentialsProvider
     */
    public function __construct(CredentialsProviderInterface|callable $credentialsProvider)
    {
        $this->credentialsProvider = $credentialsProvider;
    }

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

    /**
     * @param NonceValidatorInterface|callable(string, int|string): mixed $nonceValidator
     */
    public function setNonceValidator(NonceValidatorInterface|callable $nonceValidator): static
    {
        $this->nonceValidator = $nonceValidator;

        return $this;
    }

    public function setTimestampSkewSec(?int $timestampSkewSec = null): static
    {
        $this->timestampSkewSec = $timestampSkewSec;

        return $this;
    }

    public function setLocaltimeOffsetSec(?int $localtimeOffsetSec = null): static
    {
        $this->localtimeOffsetSec = $localtimeOffsetSec;

        return $this;
    }

    public function build(): Server
    {
        return new Server(
            $this->crypto ?? new Crypto(),
            $this->credentialsProvider,
            $this->timeProvider ?? DefaultTimeProviderFactory::create(),
            $this->nonceValidator ?? static fn (string $nonce, int|string $timestamp): bool => true,
            $this->timestampSkewSec ?: self::DEFAULT_TIMESTAMP_SKEW_SEC,
            $this->localtimeOffsetSec ?? 0
        );
    }

    /**
     * @param CredentialsProviderInterface|callable(string): (CredentialsInterface|null) $credentialsProvider
     */
    public static function create(CredentialsProviderInterface|callable $credentialsProvider): static
    {
        return new static($credentialsProvider);
    }
}
