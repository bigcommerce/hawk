<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Crypto;

/**
 * Typed, lenient accessors for the loosely typed `$options` arrays accepted by the client and server.
 *
 * @internal
 */
final class Options
{
    /**
     * @param array<string, mixed> $options
     * @throws \InvalidArgumentException When the value is not a scalar or Stringable.
     */
    public static function string(array $options, string $key): ?string
    {
        $value = $options[$key] ?? null;

        if (null === $value) {
            return null;
        }

        if (is_scalar($value) || $value instanceof \Stringable) {
            return (string) $value;
        }

        throw new \InvalidArgumentException(sprintf("Option '%s' must be a string.", $key));
    }

    /**
     * @param array<string, mixed> $options
     * @throws \InvalidArgumentException When the value is not numeric.
     */
    public static function int(array $options, string $key): ?int
    {
        $value = $options[$key] ?? null;

        if (null === $value) {
            return null;
        }

        if (is_int($value) || (is_string($value) && is_numeric($value))) {
            return (int) $value;
        }

        throw new \InvalidArgumentException(sprintf("Option '%s' must be an integer.", $key));
    }

    /**
     * Reads the paired "payload" and "content_type" options.
     *
     * @param array<string, mixed> $options
     * @return array{0: string|null, 1: string|null} The payload and content type, both null when neither is given.
     * @throws \InvalidArgumentException When only one of the two options is given.
     */
    public static function payload(array $options): array
    {
        $payload = self::string($options, 'payload');
        $contentType = self::string($options, 'content_type');

        if (null !== $payload && null !== $contentType) {
            return [$payload, $contentType];
        }

        if (null === $payload && null === $contentType) {
            return [null, null];
        }

        throw new \InvalidArgumentException(
            "If one of 'payload' and 'content_type' are specified, both must be specified."
        );
    }

    private function __construct()
    {
    }
}
