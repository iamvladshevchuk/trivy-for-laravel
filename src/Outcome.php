<?php

declare(strict_types=1);

namespace TrivyForLaravel;

final readonly class Outcome
{
    private function __construct(
        public string $name,
        public int $fixable,
        public int $waiting,
        public bool $complete,
    ) {}

    public static function complete(string $name, int $fixable, int $waiting): self
    {
        return new self($name, $fixable, $waiting, true);
    }

    public static function incomplete(string $name): self
    {
        return new self($name, 0, 0, false);
    }
}
