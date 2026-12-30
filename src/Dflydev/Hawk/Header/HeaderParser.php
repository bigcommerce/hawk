<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Header;

class HeaderParser
{
    /**
     * @param list<string>|null $requiredKeys
     * @return array<string, string>
     * @throws NotHawkAuthorizationException
     * @throws FieldValueParserException
     */
    public static function parseFieldValue(string $fieldValue, ?array $requiredKeys = null): array
    {
        if (!str_starts_with($fieldValue, 'Hawk')) {
            throw new NotHawkAuthorizationException();
        }

        $attributes = [];
        foreach (explode(', ', substr($fieldValue, 5)) as $part) {
            $equalsPos = strpos($part, '=');
            if (false === $equalsPos) {
                throw new FieldValueParserException('Field value contains an attribute without a value');
            }

            $attributes[substr($part, 0, $equalsPos)] = trim(substr($part, $equalsPos + 1), '"');
        }

        if (null !== $requiredKeys) {
            $missingKeys = array_filter(
                $requiredKeys,
                static fn (string $requiredKey): bool => !isset($attributes[$requiredKey])
            );

            if ([] !== $missingKeys) {
                throw new FieldValueParserException(
                    'Field value was missing the following required key(s): ' . implode(', ', $missingKeys)
                );
            }
        }

        return $attributes;
    }
}
