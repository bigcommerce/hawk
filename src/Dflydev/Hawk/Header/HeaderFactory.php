<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Header;

class HeaderFactory
{
    /**
     * @param array<string, int|string|null> $attributes
     */
    public static function create(string $fieldName, array $attributes = []): Header
    {
        $fieldValue = 'Hawk';

        $index = 0;
        foreach ($attributes as $key => $value) {
            if ($index++ > 0) {
                $fieldValue .= ',';
            }

            $fieldValue .= ' ' . $key . '="' . $value . '"';
        }

        return new Header($fieldName, $fieldValue, $attributes);
    }

    /**
     * @param list<string>|null $requiredKeys
     * @throws NotHawkAuthorizationException
     * @throws FieldValueParserException
     */
    public static function createFromString(string $fieldName, string $fieldValue, ?array $requiredKeys = null): Header
    {
        return static::create(
            $fieldName,
            HeaderParser::parseFieldValue($fieldValue, $requiredKeys)
        );
    }

    /**
     * @throws NotHawkAuthorizationException
     * @throws FieldValueParserException
     */
    public static function createFromHeaderObjectOrString(string $fieldName, Header|string $header): Header
    {
        if ($header instanceof Header) {
            return $header;
        }

        return static::createFromString($fieldName, $header);
    }
}
