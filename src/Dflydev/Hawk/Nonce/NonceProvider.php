<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Nonce;

/**
 * Generates random alphanumeric nonces using PHP's CSPRNG (random_int()).
 */
class NonceProvider implements NonceProviderInterface
{
    private const string ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

    public function __construct(private readonly int $length = 32)
    {
    }

    public function createNonce(): string
    {
        $max = strlen(self::ALPHABET) - 1;
        $nonce = '';

        for ($i = 0; $i < $this->length; $i++) {
            $nonce .= self::ALPHABET[random_int(0, $max)];
        }

        return $nonce;
    }
}
