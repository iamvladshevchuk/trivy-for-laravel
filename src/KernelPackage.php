<?php

declare(strict_types=1);

namespace TrivyForLaravel;

final readonly class KernelPackage
{
    public function __construct(public string $source, public string $version) {}
}
