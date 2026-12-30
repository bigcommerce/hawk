<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Server;

use Dflydev\Hawk\Credentials\CallbackCredentialsProvider;
use Dflydev\Hawk\Credentials\CredentialsInterface;
use Dflydev\Hawk\Credentials\CredentialsProviderInterface;
use Dflydev\Hawk\Crypto\Artifacts;
use Dflydev\Hawk\Crypto\Crypto;
use Dflydev\Hawk\Crypto\Options;
use Dflydev\Hawk\Header\Header;
use Dflydev\Hawk\Header\HeaderFactory;
use Dflydev\Hawk\Nonce\CallbackNonceValidator;
use Dflydev\Hawk\Nonce\NonceValidatorInterface;
use Dflydev\Hawk\Time\TimeProviderInterface;

class Server implements ServerInterface
{
    private readonly CredentialsProviderInterface $credentialsProvider;
    private readonly NonceValidatorInterface $nonceValidator;

    /**
     * @param CredentialsProviderInterface|callable(string): (CredentialsInterface|null) $credentialsProvider
     * @param NonceValidatorInterface|callable(string, int|string): mixed $nonceValidator
     */
    public function __construct(
        private readonly Crypto $crypto,
        CredentialsProviderInterface|callable $credentialsProvider,
        private readonly TimeProviderInterface $timeProvider,
        NonceValidatorInterface|callable $nonceValidator,
        private readonly int $timestampSkewSec,
        private readonly int $localtimeOffsetSec,
    ) {
        $this->credentialsProvider = $credentialsProvider instanceof CredentialsProviderInterface
            ? $credentialsProvider
            : new CallbackCredentialsProvider($credentialsProvider);

        $this->nonceValidator = $nonceValidator instanceof NonceValidatorInterface
            ? $nonceValidator
            : new CallbackNonceValidator($nonceValidator);
    }

    public function authenticate(
        string $method,
        string $host,
        int $port,
        string $resource,
        ?string $contentType = null,
        ?string $payload = null,
        Header|string|null $header = null
    ): Response {
        if (null === $header) {
            throw new UnauthorizedException('Missing Authorization header');
        }

        $header = HeaderFactory::createFromHeaderObjectOrString('Authorization', $header);

        // Measure now before any other processing
        $now = $this->timeProvider->createTimestamp() + $this->localtimeOffsetSec;

        $id = $header->attribute('id');
        $timestamp = $header->attribute('ts');
        $nonce = $header->attribute('nonce');
        $mac = $header->attribute('mac');

        if (null === $id || null === $timestamp || null === $nonce || null === $mac) {
            throw new UnauthorizedException('Missing attributes');
        }

        $artifacts = new Artifacts(
            $method,
            $host,
            $port,
            $resource,
            $timestamp,
            $nonce,
            $header->attribute('ext'),
            $payload,
            $contentType,
            $header->attribute('hash'),
            $header->attribute('app'),
            $header->attribute('dlg')
        );

        $credentials = $this->credentialsProvider->loadCredentialsById($id);
        if (null === $credentials) {
            throw new UnauthorizedException('Unknown credentials');
        }

        $calculatedMac = $this->crypto->calculateMac('header', $credentials, $artifacts);

        if (!$this->crypto->fixedTimeComparison($calculatedMac, $mac)) {
            throw new UnauthorizedException('Bad MAC');
        }

        if (null !== $payload) {
            $hash = $artifacts->hash();
            if (null === $hash) {
                // Should this ever happen? Difficult to get a this far if
                // hash is missing as the MAC will probably be wrong anyway.
                throw new UnauthorizedException('Missing required payload hash');
            }

            $calculatedHash = $this->crypto->calculatePayloadHash(
                $payload,
                $credentials->algorithm(),
                $contentType ?? ''
            );

            if (!$this->crypto->fixedTimeComparison($calculatedHash, $hash)) {
                throw new UnauthorizedException('Bad payload hash');
            }
        }

        if (!$this->nonceValidator->validateNonce($nonce, $timestamp)) {
            throw new UnauthorizedException('Invalid nonce');
        }

        if (abs((int) $timestamp - $now) > $this->timestampSkewSec) {
            $ts = $this->timeProvider->createTimestamp() + $this->localtimeOffsetSec;
            $tsm = $this->crypto->calculateTsMac($ts, $credentials);

            throw new UnauthorizedException('Stale timestamp', ['ts' => $ts, 'tsm' => $tsm]);
        }

        return new Response($credentials, $artifacts);
    }

    /**
     * Supported options: payload, content_type (both or neither), ext.
     *
     * @param array<string, mixed> $options
     * @throws \InvalidArgumentException When only one of payload/content_type is given.
     */
    public function createHeader(CredentialsInterface $credentials, Artifacts $artifacts, array $options = []): Header
    {
        [$payload, $contentType] = Options::payload($options);
        $hash = null !== $payload && null !== $contentType
            ? $this->crypto->calculatePayloadHash($payload, $credentials->algorithm(), $contentType)
            : null;

        $ext = Options::string($options, 'ext');

        $responseArtifacts = new Artifacts(
            $artifacts->method(),
            $artifacts->host(),
            $artifacts->port(),
            $artifacts->resource(),
            $artifacts->timestamp(),
            $artifacts->nonce(),
            $ext,
            $payload,
            $contentType,
            $hash,
            $artifacts->app(),
            $artifacts->dlg()
        );

        $attributes = [
            'mac' => $this->crypto->calculateMac('response', $credentials, $responseArtifacts),
        ];

        if (null !== $hash) {
            $attributes['hash'] = $hash;
        }

        if ($ext) {
            $attributes['ext'] = $ext;
        }

        return HeaderFactory::create('Server-Authorization', $attributes);
    }

    public function authenticatePayload(
        CredentialsInterface $credentials,
        string $payload,
        string $contentType,
        string $hash
    ): bool {
        $calculatedHash = $this->crypto->calculatePayloadHash($payload, $credentials->algorithm(), $contentType);

        return $this->crypto->fixedTimeComparison($calculatedHash, $hash);
    }

    public function authenticateBewit(string $host, int $port, string $resource): Response
    {
        // Measure now before any other processing
        $now = $this->timeProvider->createTimestamp() + $this->localtimeOffsetSec;

        if (!preg_match('/^(\/.*)([\?&])bewit\=([^&$]*)(?:&(.+))?$/', $resource, $resourceParts)) {
            throw new UnauthorizedException('Malformed resource or does not contain bewit');
        }

        $bewit = base64_decode(strtr($resourceParts[3], '-_', '+/'));
        $bewitParts = explode('\\', $bewit);
        if (4 !== count($bewitParts)) {
            throw new UnauthorizedException('Malformed bewit');
        }

        [$id, $exp, $mac, $ext] = $bewitParts;

        if ((int) $exp < $now) {
            throw new UnauthorizedException('Access expired');
        }

        $resource = $resourceParts[1];
        if (isset($resourceParts[4])) {
            $resource .= $resourceParts[2] . $resourceParts[4];
        }

        $artifacts = new Artifacts('GET', $host, $port, $resource, $exp, '', $ext);

        $credentials = $this->credentialsProvider->loadCredentialsById($id);
        if (null === $credentials) {
            throw new UnauthorizedException('Unknown credentials');
        }

        $calculatedMac = $this->crypto->calculateMac('bewit', $credentials, $artifacts);

        if (!$this->crypto->fixedTimeComparison($calculatedMac, $mac)) {
            throw new UnauthorizedException('Bad MAC');
        }

        return new Response($credentials, $artifacts);
    }
}
