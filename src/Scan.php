<?php

declare(strict_types=1);

namespace TrivyForLaravel;

final readonly class Scan
{
    /**
     * @param  list<Finding>  $findings
     * @param  array<string, string>  $packages  Versions of the packages that hold a program or a kernel, without the epoch and the revision
     * @param  string  $system  Such as "ubuntu 24.04"
     * @param  array<string, KernelPackage>  $kernelPackages  The packages built from a kernel
     */
    public function __construct(
        public array $findings,
        public array $packages,
        public string $system = '',
        public array $kernelPackages = [],
    ) {}
}
