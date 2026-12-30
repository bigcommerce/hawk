<?php

namespace Dflydev\Hawk\Nonce;

use PHPUnit\Framework\TestCase;

class NonceProviderTest extends TestCase
{
    public function testShouldCreateAlphanumericNonceOfDefaultLength()
    {
        $nonce = (new NonceProvider())->createNonce();

        $this->assertMatchesRegularExpression('/^[A-Za-z0-9]{32}$/', $nonce);
    }

    public function testShouldCreateNonceOfRequestedLength()
    {
        $nonce = (new NonceProvider(8))->createNonce();

        $this->assertMatchesRegularExpression('/^[A-Za-z0-9]{8}$/', $nonce);
    }

    public function testShouldCreateDifferentNonces()
    {
        $provider = new NonceProvider();

        $this->assertNotSame($provider->createNonce(), $provider->createNonce());
    }

    public function testDefaultFactoryShouldCreateNonceProvider()
    {
        $this->assertInstanceOf(NonceProvider::class, DefaultNonceProviderFactory::create());
    }
}
