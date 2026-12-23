<?php

declare(strict_types=1);

namespace TrivyForLaravel;

final readonly class Scan
{
    /**
     * @param  list<Finding>  $findings
     * @param  array<string, string>  $packages  Versions of the packages that hold a program or a kernel
     */
    public function __construct(public array $findings, public array $packages) {}
}
