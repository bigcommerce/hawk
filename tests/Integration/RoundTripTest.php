<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Tests\Integration;

use Dflydev\Hawk\Client\Client;
use Dflydev\Hawk\Client\ClientBuilder;
use Dflydev\Hawk\Credentials\Credentials;
use Dflydev\Hawk\Server\Server;
use Dflydev\Hawk\Server\ServerBuilder;
use Dflydev\Hawk\Server\UnauthorizedException;
use PHPUnit\Framework\TestCase;

/**
 * Exercises the real client against the real server with the default providers (system clock, random nonces).
 */
class RoundTripTest extends TestCase
{
    private Client $client;
    private Server $server;
    /** @var array<string, true> */
    private array $seenNonces = [];

    protected function setUp(): void
    {
        $this->seenNonces = [];
        $this->client = ClientBuilder::create()->build();
        $this->server = ServerBuilder::create(
            fn (string $id) => 'client-1' === $id ? new Credentials('s3cret', 'sha256', 'client-1') : null
        )->setNonceValidator(function (string $nonce): bool {
            if (isset($this->seenNonces[$nonce])) {
                return false;
            }
            $this->seenNonces[$nonce] = true;

            return true;
        })->build();
    }

    public function testSignedGetRequestIsAccepted(): void
    {
        $request = $this->client->createRequest($this->credentials(), 'https://api.example.com/v1/things?a=1', 'GET');

        $response = $this->server->authenticate(
            'GET',
            'api.example.com',
            443,
            '/v1/things?a=1',
            null,
            null,
            $request->header()
        );

        $this->assertSame('client-1', $response->credentials()->id());
    }

    public function testSignedPostWithPayloadIsAcceptedAndTheResponseVerifies(): void
    {
        $body = '{"amount":100}';
        $request = $this->client->createRequest(
            $this->credentials(),
            'http://api.example.com:8080/payments',
            'POST',
            ['payload' => $body, 'content_type' => 'application/json', 'ext' => 'trace-42']
        );

        $received = $this->server->authenticate(
            'POST',
            'api.example.com',
            8080,
            '/payments',
            'application/json; charset=utf-8',
            $body,
            $request->header()->fieldValue()
        );
        $this->assertSame('trace-42', $received->artifacts()->ext());

        $responseBody = '{"status":"ok"}';
        $serverHeader = $this->server->createHeader($received->credentials(), $received->artifacts(), [
            'payload' => $responseBody,
            'content_type' => 'application/json',
        ]);

        $this->assertTrue($this->client->authenticate(
            $this->credentials(),
            $request,
            $serverHeader->fieldValue(),
            ['payload' => $responseBody, 'content_type' => 'application/json']
        ));
        $this->assertFalse($this->client->authenticate(
            $this->credentials(),
            $request,
            $serverHeader->fieldValue(),
            ['payload' => '{"status":"tampered"}', 'content_type' => 'application/json']
        ));
    }

    public function testTamperedBodyIsRejected(): void
    {
        $request = $this->client->createRequest(
            $this->credentials(),
            'https://api.example.com/payments',
            'POST',
            ['payload' => '{"amount":100}', 'content_type' => 'application/json']
        );

        $this->expectException(UnauthorizedException::class);
        $this->expectExceptionMessage('Bad payload hash');

        $this->server->authenticate(
            'POST',
            'api.example.com',
            443,
            '/payments',
            'application/json',
            '{"amount":999999}',
            $request->header()
        );
    }

    public function testReplayedRequestIsRejectedByTheNonceValidator(): void
    {
        $request = $this->client->createRequest($this->credentials(), 'https://api.example.com/x', 'GET');
        $this->server->authenticate('GET', 'api.example.com', 443, '/x', null, null, $request->header());

        $this->expectException(UnauthorizedException::class);
        $this->expectExceptionMessage('Invalid nonce');

        $this->server->authenticate('GET', 'api.example.com', 443, '/x', null, null, $request->header());
    }

    public function testWrongSecretIsRejected(): void
    {
        $request = $this->client->createRequest(
            new Credentials('wrong-secret', 'sha256', 'client-1'),
            'https://api.example.com/x',
            'GET'
        );

        $this->expectException(UnauthorizedException::class);
        $this->expectExceptionMessage('Bad MAC');

        $this->server->authenticate('GET', 'api.example.com', 443, '/x', null, null, $request->header());
    }

    public function testClientClockSkewIsDetectedAndCorrectable(): void
    {
        $skewedClient = ClientBuilder::create()->setLocaltimeOffset(-3600)->build();
        $request = $skewedClient->createRequest($this->credentials(), 'https://api.example.com/x', 'GET');

        try {
            $this->server->authenticate('GET', 'api.example.com', 443, '/x', null, null, $request->header());
            $this->fail('Expected a stale timestamp');
        } catch (UnauthorizedException $e) {
            $this->assertSame('Stale timestamp', $e->getMessage());
            $serverTime = (int) $e->getHeader()->attribute('ts');
            $offset = $serverTime - time();
        }

        $corrected = ClientBuilder::create()->setLocaltimeOffset($offset)->build();
        $retry = $corrected->createRequest($this->credentials(), 'https://api.example.com/x', 'GET');

        $this->assertSame(
            'client-1',
            $this->server->authenticate('GET', 'api.example.com', 443, '/x', null, null, $retry->header())
                ->credentials()
                ->id()
        );
    }

    public function testBewitRoundTripWithQueryStringBeforeAndAfterTheBewit(): void
    {
        $bewit = $this->client->createBewit(
            $this->credentials(),
            'https://api.example.com/download?file=a.txt',
            300,
            ['ext' => 'extra']
        );

        $afterQuery = $this->server->authenticateBewit('api.example.com', 443, "/download?file=a.txt&bewit=$bewit");
        $this->assertSame('/download?file=a.txt', $afterQuery->artifacts()->resource());
        $this->assertSame('extra', $afterQuery->artifacts()->ext());

        $beforeQuery = $this->server->authenticateBewit('api.example.com', 443, "/download?bewit=$bewit&file=a.txt");
        $this->assertSame('/download?file=a.txt', $beforeQuery->artifacts()->resource());
    }

    public function testExpiredBewitIsRejected(): void
    {
        $bewit = $this->client->createBewit($this->credentials(), 'https://api.example.com/download', -10);

        $this->expectException(UnauthorizedException::class);
        $this->expectExceptionMessage('Access expired');

        $this->server->authenticateBewit('api.example.com', 443, "/download?bewit=$bewit");
    }

    private function credentials(): Credentials
    {
        return new Credentials('s3cret', 'sha256', 'client-1');
    }
}
