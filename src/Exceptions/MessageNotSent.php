<?php

declare(strict_types=1);

namespace TrivyForLaravel\Exceptions;

use RuntimeException;

final class MessageNotSent extends RuntimeException
{
    public static function unreachable(): self
    {
        return new self('The Trivy report was not sent: Telegram could not be reached.');
    }

    public static function refused(int $status, string $description): self
    {
        return new self("The Trivy report was not sent: Telegram answered {$status} ({$description}).");
    }
}
