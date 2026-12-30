<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Tests\Unit;

use Dflydev\Hawk\Credentials\CallbackCredentialsProvider;
use Dflydev\Hawk\Credentials\Credentials;
use Dflydev\Hawk\Credentials\CredentialsInterface;
use Dflydev\Hawk\Header\HeaderFactory;
use Dflydev\Hawk\Header\NotHawkAuthorizationException;
use Dflydev\Hawk\Nonce\NonceValidatorInterface;
use Dflydev\Hawk\Server\Server;
use Dflydev\Hawk\Server\ServerBuilder;
use Dflydev\Hawk\Server\UnauthorizedException;
use Dflydev\Hawk\Time\ConstantTimeProvider;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class ServerTest extends TestCase
{
    private const int NOW = 1368996800;
    private const string BEWIT_RESOURCE = '/posts?bewit=ZXhxYlpXdHlrRlpJaDJEN2NYaTlkQVwxMzY4OTk2ODAwXE8wbWhwcmdvWHFGNDhEbHc1RldBV3ZWUUlwZ0dZc3FzWDc2dHBvNkt5cUk9XA';
    private const string PAYLOAD = '{"type":"https://tent.io/types/status/v0#"}';
    private const string CONTENT_TYPE = 'application/vnd.tent.post.v0+json';
    private const string AUTHORIZATION = 'Hawk id="exqbZWtykFZIh2D7cXi9dA", ts="1368996800", nonce="3yuYCD4Z", '
        . 'hash="neQFHgYKl/jFqDINrC21uLS0gkFglTz789rzcSr7HYU=", '
        . 'mac="2sttHCQJG9ejj1x7eCi35FP23Miu9VtlaUgwk68DTpM=", app="wn6yzHGe5TLaT-fvOPbAyQ"';

    public function testShouldAuthenticateBewit(): void
    {
        $response = $this->server()->authenticateBewit('example.com', 443, self::BEWIT_RESOURCE);

        $this->assertSame('/posts', $response->artifacts()->resource());
        $this->assertSame('exqbZWtykFZIh2D7cXi9dA', $response->credentials()->id());
    }

    public function testBewitIsRejectedOnceExpired(): void
    {
        $server = $this->server(fn (ServerBuilder $builder) => $builder->setTimeProvider(
            new ConstantTimeProvider(self::NOW + 1)
        ));

        $this->assertUnauthorized('Access expired', fn () => $server->authenticateBewit('example.com', 443, self::BEWIT_RESOURCE));
    }

    public function testBewitIsRejectedWhenHostDiffers(): void
    {
        $this->assertUnauthorized(
            'Bad MAC',
            fn () => $this->server()->authenticateBewit('evil.example.org', 443, self::BEWIT_RESOURCE)
        );
    }

    public function testBewitIsRejectedWhenResourceDiffers(): void
    {
        $tampered = str_replace('/posts?', '/admin?', self::BEWIT_RESOURCE);

        $this->assertUnauthorized('Bad MAC', fn () => $this->server()->authenticateBewit('example.com', 443, $tampered));
    }

    public function testBewitRequiresABewitParameter(): void
    {
        $this->assertUnauthorized(
            'Malformed resource or does not contain bewit',
            fn () => $this->server()->authenticateBewit('example.com', 443, '/posts?foo=bar')
        );
    }

    #[DataProvider('malformedBewitProvider')]
    public function testMalformedBewitsAreRejectedWithoutWarnings(string $bewit): void
    {
        $this->assertUnauthorized(
            'Malformed bewit',
            fn () => $this->server()->authenticateBewit('example.com', 443, '/posts?bewit=' . $bewit)
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function malformedBewitProvider(): iterable
    {
        $encode = static fn (string $raw): string => rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');

        yield 'empty' => [''];
        yield 'not base64' => ['!!!'];
        yield 'too few parts' => [$encode('id\\123')];
        yield 'too many parts' => [$encode('id\\123\\mac\\ext\\extra')];
    }

    public function testBewitWithUnknownCredentialsIsRejected(): void
    {
        $server = ServerBuilder::create(fn (string $id) => null)
            ->setTimeProvider(new ConstantTimeProvider(self::NOW))
            ->build();

        $this->assertUnauthorized('Unknown credentials', fn () => $server->authenticateBewit('example.com', 443, self::BEWIT_RESOURCE));
    }

    public function testShouldAuthenticateTheTentTestVectorRequest(): void
    {
        $response = $this->server()->authenticate(
            'POST',
            'example.com',
            443,
            '/posts',
            self::CONTENT_TYPE,
            self::PAYLOAD,
            self::AUTHORIZATION
        );

        $this->assertSame('exqbZWtykFZIh2D7cXi9dA', $response->credentials()->id());
        $this->assertSame('wn6yzHGe5TLaT-fvOPbAyQ', $response->artifacts()->app());
    }

    public function testAcceptsAParsedHeaderObject(): void
    {
        $header = HeaderFactory::createFromString('Authorization', self::AUTHORIZATION);

        $response = $this->server()->authenticate('POST', 'example.com', 443, '/posts', self::CONTENT_TYPE, self::PAYLOAD, $header);

        $this->assertSame('3yuYCD4Z', $response->artifacts()->nonce());
    }

    public function testMissingHeaderIsUnauthorized(): void
    {
        $this->assertUnauthorized(
            'Missing Authorization header',
            fn () => $this->server()->authenticate('GET', 'example.com', 443, '/posts')
        );
    }

    public function testNonHawkHeaderIsReportedAsSuch(): void
    {
        $this->expectException(NotHawkAuthorizationException::class);

        $this->server()->authenticate('GET', 'example.com', 443, '/posts', null, null, 'Bearer abc');
    }

    #[DataProvider('missingAttributeProvider')]
    public function testMissingRequiredAttributesAreUnauthorized(string $header): void
    {
        $this->assertUnauthorized(
            'Missing attributes',
            fn () => $this->server()->authenticate('GET', 'example.com', 443, '/posts', null, null, $header)
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function missingAttributeProvider(): iterable
    {
        yield 'no id' => ['Hawk ts="1368996800", nonce="n", mac="m"'];
        yield 'no ts' => ['Hawk id="exqbZWtykFZIh2D7cXi9dA", nonce="n", mac="m"'];
        yield 'no nonce' => ['Hawk id="exqbZWtykFZIh2D7cXi9dA", ts="1368996800", mac="m"'];
        yield 'no mac' => ['Hawk id="exqbZWtykFZIh2D7cXi9dA", ts="1368996800", nonce="n"'];
    }

    public function testUnknownCredentialsAreUnauthorizedInsteadOfAnInternalError(): void
    {
        $server = ServerBuilder::create(fn (string $id) => null)
            ->setTimeProvider(new ConstantTimeProvider(self::NOW))
            ->build();

        $this->assertUnauthorized(
            'Unknown credentials',
            fn () => $server->authenticate('POST', 'example.com', 443, '/posts', self::CONTENT_TYPE, self::PAYLOAD, self::AUTHORIZATION)
        );
    }

    public function testBadMacIsUnauthorized(): void
    {
        $this->assertUnauthorized(
            'Bad MAC',
            fn () => $this->server()->authenticate('POST', 'example.com', 443, '/other', self::CONTENT_TYPE, self::PAYLOAD, self::AUTHORIZATION)
        );
    }

    public function testTamperedPayloadIsUnauthorized(): void
    {
        $this->assertUnauthorized(
            'Bad payload hash',
            fn () => $this->server()->authenticate('POST', 'example.com', 443, '/posts', self::CONTENT_TYPE, '{"tampered":true}', self::AUTHORIZATION)
        );
    }

    public function testPayloadWithoutHashAttributeIsUnauthorized(): void
    {
        $unsigned = 'Hawk id="exqbZWtykFZIh2D7cXi9dA", ts="1368996800", nonce="3yuYCD4Z", '
            . 'mac="OO2ldBDSw8KmNHlEdTC4BciIl8+uiuCRvCnJ9KkcR3Y="';

        $this->assertUnauthorized(
            'Missing required payload hash',
            fn () => $this->server()->authenticate('POST', 'example.com', 443, '/posts', self::CONTENT_TYPE, self::PAYLOAD, $unsigned)
        );
    }

    public function testRejectedNonceIsUnauthorized(): void
    {
        $server = $this->server(fn (ServerBuilder $builder) => $builder->setNonceValidator(
            fn (string $nonce, int|string $timestamp): bool => false
        ));

        $this->assertUnauthorized(
            'Invalid nonce',
            fn () => $server->authenticate('POST', 'example.com', 443, '/posts', self::CONTENT_TYPE, self::PAYLOAD, self::AUTHORIZATION)
        );
    }

    public function testNonceValidatorReceivesNonceAndTimestamp(): void
    {
        $seen = null;
        $server = $this->server(function (ServerBuilder $builder) use (&$seen): void {
            $builder->setNonceValidator(function (string $nonce, int|string $timestamp) use (&$seen): bool {
                $seen = [$nonce, $timestamp];

                return true;
            });
        });

        $server->authenticate('POST', 'example.com', 443, '/posts', self::CONTENT_TYPE, self::PAYLOAD, self::AUTHORIZATION);

        $this->assertSame(['3yuYCD4Z', '1368996800'], $seen);
    }

    public function testNonceValidatorObjectsAreAccepted(): void
    {
        $validator = new class implements NonceValidatorInterface {
            public function validateNonce(string $nonce, int|string $timestamp): bool
            {
                return false;
            }
        };
        $server = $this->server(fn (ServerBuilder $builder) => $builder->setNonceValidator($validator));

        $this->assertUnauthorized(
            'Invalid nonce',
            fn () => $server->authenticate('POST', 'example.com', 443, '/posts', self::CONTENT_TYPE, self::PAYLOAD, self::AUTHORIZATION)
        );
    }

    public function testTimestampWithinSkewIsAcceptedIncludingTheBoundary(): void
    {
        foreach ([self::NOW - 60, self::NOW + 60] as $serverTime) {
            $server = $this->server(fn (ServerBuilder $builder) => $builder->setTimeProvider(new ConstantTimeProvider($serverTime)));

            $response = $server->authenticate('POST', 'example.com', 443, '/posts', self::CONTENT_TYPE, self::PAYLOAD, self::AUTHORIZATION);

            $this->assertSame('3yuYCD4Z', $response->artifacts()->nonce());
        }
    }

    public function testStaleTimestampCarriesTheServerTimeForClientResync(): void
    {
        $serverTime = self::NOW + 61;
        $server = $this->server(fn (ServerBuilder $builder) => $builder->setTimeProvider(new ConstantTimeProvider($serverTime)));

        try {
            $server->authenticate('POST', 'example.com', 443, '/posts', self::CONTENT_TYPE, self::PAYLOAD, self::AUTHORIZATION);
            $this->fail('Expected an UnauthorizedException');
        } catch (UnauthorizedException $e) {
            $this->assertSame('Stale timestamp', $e->getMessage());
            $header = $e->getHeader();
            $this->assertSame('WWW-Authenticate', $header->fieldName());
            $this->assertSame((string) $serverTime, $header->attribute('ts'));
            $this->assertSame('Stale timestamp', $header->attribute('error'));
            $this->assertSame(
                (new \Dflydev\Hawk\Crypto\Crypto())->calculateTsMac($serverTime, self::credentials()),
                $header->attribute('tsm')
            );
        }
    }

    public function testCustomSkewAndLocaltimeOffsetAreHonoured(): void
    {
        $server = $this->server(
            fn (ServerBuilder $builder) => $builder
                ->setTimeProvider(new ConstantTimeProvider(self::NOW + 500))
                ->setTimestampSkewSec(10)
                ->setLocaltimeOffsetSec(-495)
        );

        $response = $server->authenticate('POST', 'example.com', 443, '/posts', self::CONTENT_TYPE, self::PAYLOAD, self::AUTHORIZATION);

        $this->assertSame('3yuYCD4Z', $response->artifacts()->nonce());
    }

    public function testCredentialsProviderObjectsAreAccepted(): void
    {
        $provider = new CallbackCredentialsProvider(fn (string $id) => self::credentials());
        $server = ServerBuilder::create($provider)->setTimeProvider(new ConstantTimeProvider(self::NOW))->build();

        $response = $server->authenticate('POST', 'example.com', 443, '/posts', self::CONTENT_TYPE, self::PAYLOAD, self::AUTHORIZATION);

        $this->assertSame('exqbZWtykFZIh2D7cXi9dA', $response->credentials()->id());
    }

    public function testCreateHeaderMatchesTheTentServerResponseVector(): void
    {
        $server = $this->server();
        $request = $server->authenticate('POST', 'example.com', 443, '/posts', self::CONTENT_TYPE, self::PAYLOAD, self::AUTHORIZATION);

        $header = $server->createHeader($request->credentials(), $request->artifacts());

        $this->assertSame('Server-Authorization', $header->fieldName());
        $this->assertSame('Hawk mac="lTG3kTBr33Y97Q4KQSSamu9WY/mOUKnZzq/ho9x+yxw="', $header->fieldValue());
    }

    public function testCreateHeaderIncludesHashAndExtWhenGiven(): void
    {
        $server = $this->server();
        $request = $server->authenticate('POST', 'example.com', 443, '/posts', self::CONTENT_TYPE, self::PAYLOAD, self::AUTHORIZATION);

        $header = $server->createHeader($request->credentials(), $request->artifacts(), [
            'payload' => self::PAYLOAD,
            'content_type' => self::CONTENT_TYPE,
            'ext' => 'some-ext',
        ]);

        $this->assertSame('neQFHgYKl/jFqDINrC21uLS0gkFglTz789rzcSr7HYU=', $header->attribute('hash'));
        $this->assertSame('some-ext', $header->attribute('ext'));
    }

    public function testCreateHeaderRequiresPayloadAndContentTypeTogether(): void
    {
        $server = $this->server();
        $request = $server->authenticate('POST', 'example.com', 443, '/posts', self::CONTENT_TYPE, self::PAYLOAD, self::AUTHORIZATION);

        $this->expectException(\InvalidArgumentException::class);

        $server->createHeader($request->credentials(), $request->artifacts(), ['payload' => self::PAYLOAD]);
    }

    public function testAuthenticatePayload(): void
    {
        $server = $this->server();
        $hash = 'neQFHgYKl/jFqDINrC21uLS0gkFglTz789rzcSr7HYU=';

        $this->assertTrue($server->authenticatePayload(self::credentials(), self::PAYLOAD, self::CONTENT_TYPE, $hash));
        $this->assertFalse($server->authenticatePayload(self::credentials(), 'other', self::CONTENT_TYPE, $hash));
    }

    public function testBuilderBuildsAServerWithDefaults(): void
    {
        $this->assertInstanceOf(Server::class, ServerBuilder::create(fn (string $id) => null)->build());
    }

    /**
     * @param (callable(ServerBuilder): mixed)|null $configure
     */
    private function server(?callable $configure = null): Server
    {
        $builder = ServerBuilder::create(
            fn (string $id): ?CredentialsInterface => 'exqbZWtykFZIh2D7cXi9dA' === $id ? self::credentials() : null
        )->setTimeProvider(new ConstantTimeProvider(self::NOW));

        if (null !== $configure) {
            $configure($builder);
        }

        return $builder->build();
    }

    private function assertUnauthorized(string $message, callable $callback): void
    {
        try {
            $callback();
        } catch (UnauthorizedException $e) {
            $this->assertSame($message, $e->getMessage());
            $this->assertStringContainsString('error="' . $message . '"', $e->getHeader()->fieldValue());

            return;
        }

        $this->fail("Expected UnauthorizedException with message '$message'");
    }

    private static function credentials(): Credentials
    {
        return new Credentials('HX9QcbD-r3ItFEnRcAuOSg', 'sha256', 'exqbZWtykFZIh2D7cXi9dA');
    }
}
