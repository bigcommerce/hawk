<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Tests\Unit;

use Dflydev\Hawk\Credentials\Credentials;
use Dflydev\Hawk\Credentials\CredentialsInterface;
use Dflydev\Hawk\Crypto\Artifacts;
use Dflydev\Hawk\Crypto\Crypto;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class CryptoTest extends TestCase
{
    private const string PAYLOAD = '{"type":"https://tent.io/types/status/v0#"}';
    private const string CONTENT_TYPE = 'application/vnd.tent.post.v0+json';
    private const string PAYLOAD_HASH = 'neQFHgYKl/jFqDINrC21uLS0gkFglTz789rzcSr7HYU=';

    public function testShouldCalculatePayloadHash(): void
    {
        $this->assertSame(
            self::PAYLOAD_HASH,
            (new Crypto())->calculatePayloadHash(self::PAYLOAD, 'sha256', self::CONTENT_TYPE)
        );
    }

    public function testPayloadHashIgnoresContentTypeParametersAndCase(): void
    {
        $this->assertSame(
            self::PAYLOAD_HASH,
            (new Crypto())->calculatePayloadHash(
                self::PAYLOAD,
                'sha256',
                ' Application/VND.tent.post.v0+JSON; charset=utf-8'
            )
        );
    }

    #[DataProvider('macDataProvider')]
    public function testShouldCalculateMac(
        string $expectedMac,
        string $type,
        CredentialsInterface $credentials,
        Artifacts $artifacts
    ): void {
        $this->assertSame($expectedMac, (new Crypto())->calculateMac($type, $credentials, $artifacts));
    }

    /**
     * @return iterable<string, array{string, string, CredentialsInterface, Artifacts}>
     */
    public static function macDataProvider(): iterable
    {
        $credentials = self::credentials();

        yield 'app request with hash' => [
            '2sttHCQJG9ejj1x7eCi35FP23Miu9VtlaUgwk68DTpM=',
            'header',
            $credentials,
            new Artifacts(
                'POST',
                'example.com',
                443,
                '/posts',
                1368996800,
                '3yuYCD4Z',
                null,
                self::PAYLOAD,
                self::CONTENT_TYPE,
                self::PAYLOAD_HASH,
                'wn6yzHGe5TLaT-fvOPbAyQ'
            ),
        ];

        yield 'server response (app request with hash)' => [
            'lTG3kTBr33Y97Q4KQSSamu9WY/mOUKnZzq/ho9x+yxw=',
            'response',
            $credentials,
            new Artifacts('POST', 'example.com', 443, '/posts', 1368996800, '3yuYCD4Z', null, null, null, null, 'wn6yzHGe5TLaT-fvOPbAyQ'),
        ];

        yield 'relationship request' => [
            'OO2ldBDSw8KmNHlEdTC4BciIl8+uiuCRvCnJ9KkcR3Y=',
            'header',
            $credentials,
            new Artifacts('POST', 'example.com', 443, '/posts', 1368996800, '3yuYCD4Z'),
        ];

        yield 'server response with hash (relationship request)' => [
            'LvxASIZ2gop5cwE2mNervvz6WXkPmVslwm11MDgEZ5E=',
            'response',
            $credentials,
            new Artifacts(
                'POST',
                'example.com',
                443,
                '/posts',
                1368996800,
                '3yuYCD4Z',
                null,
                self::PAYLOAD,
                self::CONTENT_TYPE,
                self::PAYLOAD_HASH
            ),
        ];

        yield 'bewit (GET /posts)' => [
            'O0mhprgoXqF48Dlw5FWAWvVQIpgGYsqsX76tpo6KyqI=',
            'bewit',
            $credentials,
            new Artifacts('GET', 'example.com', 443, '/posts', 1368996800, ''),
        ];
    }

    public function testMacNormalisesMethodCaseAndHostCase(): void
    {
        $crypto = new Crypto();
        $credentials = self::credentials();

        $this->assertSame(
            $crypto->calculateMac('header', $credentials, new Artifacts('POST', 'example.com', 443, '/posts', 1368996800, '3yuYCD4Z')),
            $crypto->calculateMac('header', $credentials, new Artifacts('post', 'EXAMPLE.com', 443, '/posts', 1368996800, '3yuYCD4Z'))
        );
    }

    public function testMacChangesWhenAnyFieldChanges(): void
    {
        $crypto = new Crypto();
        $credentials = self::credentials();
        $base = $crypto->calculateMac(
            'header',
            $credentials,
            new Artifacts('POST', 'example.com', 443, '/posts', 1368996800, '3yuYCD4Z')
        );

        $variations = [
            new Artifacts('GET', 'example.com', 443, '/posts', 1368996800, '3yuYCD4Z'),
            new Artifacts('POST', 'example.org', 443, '/posts', 1368996800, '3yuYCD4Z'),
            new Artifacts('POST', 'example.com', 80, '/posts', 1368996800, '3yuYCD4Z'),
            new Artifacts('POST', 'example.com', 443, '/other', 1368996800, '3yuYCD4Z'),
            new Artifacts('POST', 'example.com', 443, '/posts', 1368996801, '3yuYCD4Z'),
            new Artifacts('POST', 'example.com', 443, '/posts', 1368996800, 'other'),
            new Artifacts('POST', 'example.com', 443, '/posts', 1368996800, '3yuYCD4Z', 'ext'),
            new Artifacts('POST', 'example.com', 443, '/posts', 1368996800, '3yuYCD4Z', null, null, null, 'hash'),
            new Artifacts('POST', 'example.com', 443, '/posts', 1368996800, '3yuYCD4Z', null, null, null, null, 'app'),
        ];

        foreach ($variations as $index => $artifacts) {
            $this->assertNotSame(
                $base,
                $crypto->calculateMac('header', $credentials, $artifacts),
                "variation #$index should change the MAC"
            );
        }

        $this->assertNotSame(
            $base,
            $crypto->calculateMac('response', $credentials, new Artifacts('POST', 'example.com', 443, '/posts', 1368996800, '3yuYCD4Z')),
            'the type must be part of the MAC'
        );
    }

    public function testShouldCalculateTsMac(): void
    {
        $this->assertSame(
            'HPDcD5S3Kw7LM/oyoXKcgv2Z30RnOLAI5ebXpYDGfo4=',
            (new Crypto())->calculateTsMac(1368996800, self::credentials())
        );
    }

    #[DataProvider('comparisonDataProvider')]
    public function testFixedTimeComparison(string $a, string $b, bool $expected): void
    {
        $this->assertSame($expected, (new Crypto())->fixedTimeComparison($a, $b));
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function comparisonDataProvider(): iterable
    {
        yield 'equal' => ['abc123', 'abc123', true];
        yield 'both empty' => ['', '', true];
        yield 'same length, different' => ['abc123', 'abc124', false];
        yield 'prefix' => ['abc', 'abc123', false];
        yield 'longer first' => ['abc123', 'abc', false];
        yield 'empty vs non-empty' => ['', 'a', false];
    }

    private static function credentials(): Credentials
    {
        return new Credentials('HX9QcbD-r3ItFEnRcAuOSg', 'sha256', 'exqbZWtykFZIh2D7cXi9dA');
    }
}
