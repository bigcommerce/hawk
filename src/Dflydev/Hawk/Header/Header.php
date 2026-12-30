<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Header;

class Header
{
    /** @var array<string, string> */
    private readonly array $attributes;

    /**
     * @param array<string, int|string|null> $attributes
     */
    public function __construct(
        private readonly string $fieldName,
        private readonly string $fieldValue,
        array $attributes = [],
    ) {
        $this->attributes = array_map(static fn (int|string|null $value): string => (string) $value, $attributes);
    }

    public function fieldName(): string
    {
        return $this->fieldName;
    }

    public function fieldValue(): string
    {
        return $this->fieldValue;
    }

    /**
     * @param list<string>|null $keys Restrict the result to these keys; null returns every attribute.
     * @return array<string, string>
     */
    public function attributes(?array $keys = null): array
    {
        if (null === $keys) {
            return $this->attributes;
        }

        $attributes = [];
        foreach ($keys as $key) {
            if (isset($this->attributes[$key])) {
                $attributes[$key] = $this->attributes[$key];
            }
        }

        return $attributes;
    }

    public function attribute(string $key): ?string
    {
        return $this->attributes[$key] ?? null;
    }
}
