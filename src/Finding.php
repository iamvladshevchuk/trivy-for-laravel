<?php

declare(strict_types=1);

namespace TrivyForLaravel;

final readonly class Finding
{
    public function __construct(
        public string $vulnerability,
        public string $package,
        public string $type,
        public bool $fixed,
        public string $version = '',
    ) {}
}
