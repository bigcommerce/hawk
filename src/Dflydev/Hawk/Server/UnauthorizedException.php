<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Server;

use Dflydev\Hawk\Header\Header;
use Dflydev\Hawk\Header\HeaderFactory;

class UnauthorizedException extends \Exception
{
    private ?Header $header = null;

    /**
     * @param array<string, int|string> $attributes Extra attributes for the WWW-Authenticate header.
     */
    public function __construct(string $message = '', private readonly array $attributes = [])
    {
        parent::__construct($message);
    }

    /**
     * The WWW-Authenticate header to send back with the 401 response.
     */
    public function getHeader(): Header
    {
        if (null !== $this->header) {
            return $this->header;
        }

        $attributes = $this->attributes;
        if ('' !== $this->getMessage()) {
            $attributes['error'] = $this->getMessage();
        }

        return $this->header = HeaderFactory::create('WWW-Authenticate', $attributes);
    }
}
