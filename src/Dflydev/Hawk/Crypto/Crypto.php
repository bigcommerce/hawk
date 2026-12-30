<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Crypto;

use Dflydev\Hawk\Credentials\CredentialsInterface;

class Crypto
{
    public const int HEADER_VERSION = 1;

    public function calculatePayloadHash(string $payload, string $algorithm, string $contentType): string
    {
        $contentType = strtolower(trim(explode(';', $contentType, 2)[0]));

        $normalized = 'hawk.' . self::HEADER_VERSION . '.payload' . "\n" .
            $contentType . "\n" .
            $payload . "\n";

        return base64_encode(hash($algorithm, $normalized, true));
    }

    public function calculateMac(string $type, CredentialsInterface $credentials, Artifacts $attributes): string
    {
        $normalized = $this->generateNormalizedString($type, $attributes);

        return base64_encode(hash_hmac($credentials->algorithm(), $normalized, $credentials->key(), true));
    }

    public function calculateTsMac(int|string $ts, CredentialsInterface $credentials): string
    {
        $normalized = 'hawk.' . self::HEADER_VERSION . '.ts' . "\n" .
            $ts . "\n";

        return base64_encode(hash_hmac(
            $credentials->algorithm(),
            $normalized,
            $credentials->key(),
            true
        ));
    }

    public function fixedTimeComparison(string $a, string $b): bool
    {
        return hash_equals($a, $b);
    }

    private function generateNormalizedString(string $type, Artifacts $attributes): string
    {
        $normalized = 'hawk.' . self::HEADER_VERSION . '.' . $type . "\n" .
            $attributes->timestamp() . "\n" .
            $attributes->nonce() . "\n" .
            strtoupper($attributes->method()) . "\n" .
            $attributes->resource() . "\n" .
            strtolower($attributes->host()) . "\n" .
            $attributes->port() . "\n" .
            $attributes->hash() . "\n";

        if ($attributes->ext()) {
            // TODO: escape ext
            $normalized .= $attributes->ext();
        }

        $normalized .= "\n";

        if ($attributes->app()) {
            $normalized .= $attributes->app() . "\n" .
                $attributes->dlg() . "\n";
        }

        return $normalized;
    }
}
