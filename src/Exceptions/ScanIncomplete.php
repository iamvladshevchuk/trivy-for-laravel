<?php

declare(strict_types=1);

namespace TrivyForLaravel\Exceptions;

use RuntimeException;

final class ScanIncomplete extends RuntimeException
{
    public static function because(string $subject, string $reason): self
    {
        return new self("The Trivy scan of [{$subject}] is incomplete: {$reason}.");
    }
}
