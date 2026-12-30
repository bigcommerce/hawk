<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Client;

use Dflydev\Hawk\Credentials\CredentialsInterface;
use Dflydev\Hawk\Crypto\Artifacts;
use Dflydev\Hawk\Crypto\Crypto;
use Dflydev\Hawk\Crypto\Options;
use Dflydev\Hawk\Header\Header;
use Dflydev\Hawk\Header\HeaderFactory;
use Dflydev\Hawk\Nonce\NonceProviderInterface;
use Dflydev\Hawk\Time\TimeProviderInterface;

class Client implements ClientInterface
{
    public function __construct(
        private readonly Crypto $crypto,
        private readonly TimeProviderInterface $timeProvider,
        private readonly NonceProviderInterface $nonceProvider,
        private readonly int $localtimeOffset,
    ) {
    }

    /**
     * Supported options: payload, content_type (both or neither), nonce, timestamp, ext, app, dlg.
     *
     * @param array<string, mixed> $options
     * @throws \InvalidArgumentException When the URI is not absolute or only one of payload/content_type is given.
     */
    public function createRequest(
        CredentialsInterface $credentials,
        string|\Stringable $uri,
        string $method,
        array $options = []
    ): Request {
        $timestamp = $this->resolveTimestamp($options);
        ['host' => $host, 'resource' => $resource, 'port' => $port] = $this->parseUri($uri);

        $nonce = Options::string($options, 'nonce') ?? $this->nonceProvider->createNonce();

        [$payload, $contentType] = Options::payload($options);
        $hash = null !== $payload && null !== $contentType
            ? $this->crypto->calculatePayloadHash($payload, $credentials->algorithm(), $contentType)
            : null;

        $ext = Options::string($options, 'ext');
        $app = Options::string($options, 'app');
        $dlg = Options::string($options, 'dlg');

        $artifacts = new Artifacts(
            $method,
            $host,
            $port,
            $resource,
            $timestamp,
            $nonce,
            $ext,
            $payload,
            $contentType,
            $hash,
            $app,
            $dlg
        );

        $attributes = [
            'id' => $credentials->id(),
            'ts' => $artifacts->timestamp(),
            'nonce' => $artifacts->nonce(),
        ];

        if (null !== $hash) {
            $attributes['hash'] = $hash;
        }

        if (null !== $ext) {
            $attributes['ext'] = $ext;
        }

        $attributes['mac'] = $this->crypto->calculateMac('header', $credentials, $artifacts);

        if (null !== $app) {
            $attributes['app'] = $app;
        }

        if (null !== $dlg) {
            $attributes['dlg'] = $dlg;
        }

        return new Request(HeaderFactory::create('Authorization', $attributes), $artifacts);
    }

    /**
     * Verifies a Server-Authorization header received in a response.
     *
     * @param array<string, mixed> $options Supported options: payload, content_type (both or neither).
     * @throws \InvalidArgumentException When only one of payload/content_type is given.
     */
    public function authenticate(
        CredentialsInterface $credentials,
        Request $request,
        Header|string $header,
        array $options = []
    ): bool {
        $header = HeaderFactory::createFromHeaderObjectOrString('Server-Authorization', $header);

        [$payload, $contentType] = Options::payload($options);

        $artifacts = new Artifacts(
            $request->artifacts()->method(),
            $request->artifacts()->host(),
            $request->artifacts()->port(),
            $request->artifacts()->resource(),
            $request->artifacts()->timestamp(),
            $request->artifacts()->nonce(),
            $header->attribute('ext'),
            $payload,
            $contentType,
            $header->attribute('hash'),
            $request->artifacts()->app(),
            $request->artifacts()->dlg()
        );

        $mac = $this->crypto->calculateMac('response', $credentials, $artifacts);
        if ($header->attribute('mac') !== $mac) {
            return false;
        }

        if (!$payload || null === $contentType) {
            return true;
        }

        if (!$artifacts->hash()) {
            return false;
        }

        $hash = $this->crypto->calculatePayloadHash($payload, $credentials->algorithm(), $contentType);

        return $artifacts->hash() === $hash;
    }

    /**
     * Supported options: timestamp, ext.
     *
     * @param array<string, mixed> $options
     * @throws \InvalidArgumentException When the URI is not absolute.
     */
    public function createBewit(
        CredentialsInterface $credentials,
        string|\Stringable $uri,
        int $ttlSec,
        array $options = []
    ): string {
        $timestamp = $this->resolveTimestamp($options);
        ['host' => $host, 'resource' => $resource, 'port' => $port] = $this->parseUri($uri);

        $ext = Options::string($options, 'ext');

        $exp = $timestamp + $ttlSec;

        $artifacts = new Artifacts('GET', $host, $port, $resource, $exp, '', $ext);

        $bewit = implode('\\', [
            $credentials->id(),
            $exp,
            $this->crypto->calculateMac('bewit', $credentials, $artifacts),
            $ext,
        ]);

        return rtrim(strtr(base64_encode($bewit), '+/', '-_'), '=');
    }

    /**
     * @param array<string, mixed> $options
     */
    private function resolveTimestamp(array $options): int
    {
        $timestamp = Options::int($options, 'timestamp') ?? $this->timeProvider->createTimestamp();

        return $timestamp + $this->localtimeOffset;
    }

    /**
     * @return array{host: string, resource: string, port: int}
     */
    private function parseUri(string|\Stringable $uri): array
    {
        $uri = (string) $uri;
        $parsed = parse_url($uri);

        if (false === $parsed || !isset($parsed['host'], $parsed['scheme'])) {
            throw new \InvalidArgumentException(sprintf('"%s" is not an absolute URI.', $uri));
        }

        $resource = $parsed['path'] ?? '';
        if (isset($parsed['query'])) {
            $resource .= '?' . $parsed['query'];
        }

        return [
            'host' => $parsed['host'],
            'resource' => $resource,
            'port' => $parsed['port'] ?? ('https' === $parsed['scheme'] ? 443 : 80),
        ];
    }
}
