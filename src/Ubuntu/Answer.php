<?php

declare(strict_types=1);

namespace TrivyForLaravel\Ubuntu;

use Illuminate\Support\Carbon;

final readonly class Answer
{
    public function __construct(
        public string $fix,
        public string $installed,
        public int $time,
        public bool $exists = true,
    ) {}

    public static function fromArray(mixed $row): ?self
    {
        $fix = data_get($row, 'fix');
        $installed = data_get($row, 'installed');
        $time = data_get($row, 'time');
        $exists = data_get($row, 'exists');

        return is_string($fix) && is_string($installed) && is_int($time) && is_bool($exists)
            ? new self($fix, $installed, $time, $exists)
            : null;
    }

    public function isYoungerThan(int $hours): bool
    {
        $age = Carbon::now()->getTimestamp() - $this->time;

        return $age >= 0 && $age < $hours * 3600;
    }
}
