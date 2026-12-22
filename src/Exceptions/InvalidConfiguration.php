<?php

declare(strict_types=1);

namespace TrivyForLaravel\Exceptions;

use RuntimeException;

final class InvalidConfiguration extends RuntimeException
{
    public static function at(string $key, string $expected): self
    {
        return new self("The config value [{$key}] must be {$expected}.");
    }
}
