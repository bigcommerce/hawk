<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Tests\Unit;

use Dflydev\Hawk\Client\ClientBuilder;
use Dflydev\Hawk\Credentials\Credentials;
use Dflydev\Hawk\Header\HeaderFactory;
use Dflydev\Hawk\Nonce\NonceProviderInterface;
use Dflydev\Hawk\Time\ConstantTimeProvider;
use PHPUnit\Framework\TestCase;

class ClientTest extends TestCase
{
    private const string PAYLOAD = '{"type":"https://tent.io/types/status/v0#"}';
    private const string CONTENT_TYPE = 'application/vnd.tent.post.v0+json';

    public function testShouldCreateBewit(): void
    {
        $this->assertSame(
            'ZXhxYlpXdHlrRlpJaDJEN2NYaTlkQVwxMzY4OTk2ODAwXE8wbWhwcmdvWHFGNDhEbHc1RldBV3ZWUUlwZ0dZc3FzWDc2dHBvNkt5cUk9XA',
            ClientBuilder::create()->build()->createBewit(
                self::credentials(),
                'https://example.com/posts',
                0,
                ['timestamp' => 1368996800]
            )
        );
    }

    public function testBewitExpiryIsTimestampPlusTtl(): void
    {
        $client = ClientBuilder::create()->setTimeProvider(new ConstantTimeProvider(1000))->build();

        $bewit = $client->createBewit(self::credentials(), 'https://example.com/posts', 300);

        $decoded = base64_decode(strtr($bewit, '-_', '+/'));
        $this->assertSame(['exqbZWtykFZIh2D7cXi9dA', '1300'], array_slice(explode('\\', $decoded), 0, 2));
    }

    public function testBewitIsUrlSafe(): void
    {
        $client = ClientBuilder::create()->build();

        $bewit = $client->createBewit(self::credentials(), 'https://example.com/posts', 60, ['ext' => '>>>???~~~']);

        $this->assertMatchesRegularExpression('/^[A-Za-z0-9_-]+$/', $bewit);
    }

    public function testShouldCreateRequestMatchingTheTentTestVector(): void
    {
        $client = ClientBuilder::create()->build();

        $request = $client->createRequest(
            self::credentials(),
            'https://example.com/posts',
            'POST',
            [
                'timestamp' => 1368996800,
                'nonce' => '3yuYCD4Z',
                'payload' => self::PAYLOAD,
                'content_type' => self::CONTENT_TYPE,
                'app' => 'wn6yzHGe5TLaT-fvOPbAyQ',
            ]
        );

        $this->assertSame('Authorization', $request->header()->fieldName());
        $this->assertSame(
            'Hawk id="exqbZWtykFZIh2D7cXi9dA", ts="1368996800", nonce="3yuYCD4Z", '
            . 'hash="neQFHgYKl/jFqDINrC21uLS0gkFglTz789rzcSr7HYU=", '
            . 'mac="2sttHCQJG9ejj1x7eCi35FP23Miu9VtlaUgwk68DTpM=", app="wn6yzHGe5TLaT-fvOPbAyQ"',
            $request->header()->fieldValue()
        );
        $this->assertSame('example.com', $request->artifacts()->host());
        $this->assertSame(443, $request->artifacts()->port());
        $this->assertSame('/posts', $request->artifacts()->resource());
    }

    public function testRequestIncludesExtAndDlg(): void
    {
        $request = ClientBuilder::create()->build()->createRequest(
            self::credentials(),
            'https://example.com/posts',
            'GET',
            ['ext' => 'some-ext', 'app' => 'my-app', 'dlg' => 'delegator']
        );

        $this->assertSame('some-ext', $request->header()->attribute('ext'));
        $this->assertSame('my-app', $request->header()->attribute('app'));
        $this->assertSame('delegator', $request->header()->attribute('dlg'));
        $this->assertNull($request->header()->attribute('hash'));
    }

    public function testRequestUsesUriPortQueryAndDefaults(): void
    {
        $client = ClientBuilder::create()->build();

        $https = $client->createRequest(self::credentials(), 'https://example.com/a?b=1&c=2', 'GET');
        $http = $client->createRequest(self::credentials(), 'http://example.com', 'GET');
        $custom = $client->createRequest(self::credentials(), 'http://example.com:8080/x', 'GET');

        $this->assertSame([443, '/a?b=1&c=2'], [$https->artifacts()->port(), $https->artifacts()->resource()]);
        $this->assertSame([80, ''], [$http->artifacts()->port(), $http->artifacts()->resource()]);
        $this->assertSame(8080, $custom->artifacts()->port());
    }

    public function testRequestAcceptsStringableUris(): void
    {
        $uri = new class implements \Stringable {
            public function __toString(): string
            {
                return 'https://example.com/stringable';
            }
        };

        $request = ClientBuilder::create()->build()->createRequest(self::credentials(), $uri, 'GET');

        $this->assertSame('/stringable', $request->artifacts()->resource());
    }

    public function testRequestUsesProvidersAndLocaltimeOffset(): void
    {
        $nonceProvider = new class implements NonceProviderInterface {
            public function createNonce(): string
            {
                return 'fixed-nonce';
            }
        };
        $client = ClientBuilder::create()
            ->setTimeProvider(new ConstantTimeProvider(1000))
            ->setNonceProvider($nonceProvider)
            ->setLocaltimeOffset(25)
            ->build();

        $request = $client->createRequest(self::credentials(), 'https://example.com/', 'GET');

        $this->assertSame('1025', $request->header()->attribute('ts'));
        $this->assertSame('fixed-nonce', $request->header()->attribute('nonce'));
    }

    public function testNullLocaltimeOffsetMeansNoOffset(): void
    {
        $client = ClientBuilder::create()
            ->setTimeProvider(new ConstantTimeProvider(1000))
            ->setLocaltimeOffset(null)
            ->build();

        $request = $client->createRequest(self::credentials(), 'https://example.com/', 'GET');

        $this->assertSame('1000', $request->header()->attribute('ts'));
    }

    public function testRequestRejectsRelativeUris(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        ClientBuilder::create()->build()->createRequest(self::credentials(), '/just/a/path', 'GET');
    }

    public function testRequestRequiresPayloadAndContentTypeTogether(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        ClientBuilder::create()->build()->createRequest(
            self::credentials(),
            'https://example.com/',
            'POST',
            ['payload' => 'only a payload']
        );
    }

    public function testShouldAuthenticateServerResponse(): void
    {
        $client = ClientBuilder::create()->build();
        $request = $client->createRequest(
            self::credentials(),
            'https://example.com/posts',
            'POST',
            ['timestamp' => 1368996800, 'nonce' => '3yuYCD4Z', 'app' => 'wn6yzHGe5TLaT-fvOPbAyQ']
        );

        $this->assertTrue($client->authenticate(
            self::credentials(),
            $request,
            'Hawk mac="lTG3kTBr33Y97Q4KQSSamu9WY/mOUKnZzq/ho9x+yxw="'
        ));
        $this->assertTrue($client->authenticate(
            self::credentials(),
            $request,
            HeaderFactory::create('Server-Authorization', ['mac' => 'lTG3kTBr33Y97Q4KQSSamu9WY/mOUKnZzq/ho9x+yxw='])
        ));
        $this->assertFalse($client->authenticate(
            self::credentials(),
            $request,
            'Hawk mac="LvxASIZ2gop5cwE2mNervvz6WXkPmVslwm11MDgEZ5E="'
        ));
    }

    public function testAuthenticateRequiresPayloadAndContentTypeTogether(): void
    {
        $client = ClientBuilder::create()->build();
        $request = $client->createRequest(self::credentials(), 'https://example.com/', 'GET');

        $this->expectException(\InvalidArgumentException::class);

        $client->authenticate(self::credentials(), $request, 'Hawk mac="x"', ['content_type' => 'text/plain']);
    }

    private static function credentials(): Credentials
    {
        return new Credentials('HX9QcbD-r3ItFEnRcAuOSg', 'sha256', 'exqbZWtykFZIh2D7cXi9dA');
    }
}
