<?php

declare(strict_types=1);

namespace TrivyForLaravel;

final readonly class Scan
{
    /**
     * @param  list<Finding>  $findings
     * @param  array<string, string>  $packages  Versions of the packages that hold a program or a kernel
     * @param  string  $system  Such as "ubuntu 24.04"
     * @param  array<string, string>  $kernelSources  Source packages of the packages built from a kernel
     */
    public function __construct(
        public array $findings,
        public array $packages,
        public string $system = '',
        public array $kernelSources = [],
    ) {}
}
