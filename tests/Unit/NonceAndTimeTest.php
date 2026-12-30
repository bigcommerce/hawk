<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Tests\Unit;

use Dflydev\Hawk\Nonce\CallbackNonceValidator;
use Dflydev\Hawk\Nonce\DefaultNonceProviderFactory;
use Dflydev\Hawk\Nonce\NonceProvider;
use Dflydev\Hawk\Time\ConstantTimeProvider;
use Dflydev\Hawk\Time\DefaultTimeProviderFactory;
use PHPUnit\Framework\TestCase;

class NonceAndTimeTest extends TestCase
{
    public function testNonceIs32AlphanumericCharactersByDefault(): void
    {
        $nonce = (new NonceProvider())->createNonce();

        $this->assertMatchesRegularExpression('/^[A-Za-z0-9]{32}$/', $nonce);
    }

    public function testNonceLengthIsConfigurable(): void
    {
        $this->assertSame(8, strlen((new NonceProvider(8))->createNonce()));
    }

    public function testNoncesAreUnique(): void
    {
        $provider = DefaultNonceProviderFactory::create();
        $nonces = [];
        for ($i = 0; $i < 200; $i++) {
            $nonces[] = $provider->createNonce();
        }

        $this->assertCount(200, array_unique($nonces));
    }

    public function testCallbackNonceValidatorPassesArgumentsAndCoercesToBool(): void
    {
        $seen = [];
        $validator = new CallbackNonceValidator(function (string $nonce, int|string $timestamp) use (&$seen) {
            $seen = [$nonce, $timestamp];

            return 1;
        });

        $this->assertTrue($validator->validateNonce('abc', 123));
        $this->assertSame(['abc', 123], $seen);
        $this->assertFalse((new CallbackNonceValidator(fn () => null))->validateNonce('abc', 123));
    }

    public function testTimeProviders(): void
    {
        $this->assertSame(1368996800, (new ConstantTimeProvider(1368996800))->createTimestamp());

        $before = time();
        $now = DefaultTimeProviderFactory::create()->createTimestamp();
        $this->assertGreaterThanOrEqual($before, $now);
        $this->assertLessThanOrEqual(time(), $now);
    }
}
