<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Header;

class NotHawkAuthorizationException extends \Exception
{
    public function __construct()
    {
        parent::__construct('Field value does not start with Hawk');
    }
}
