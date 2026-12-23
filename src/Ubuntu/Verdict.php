<?php

declare(strict_types=1);

namespace TrivyForLaravel\Ubuntu;

final readonly class Verdict
{
    /**
     * @param  list<string>  $fixed  Vulnerabilities that the running kernel already has the fix for
     * @param  list<string>  $warnings
     * @param  bool  $complete  Whether every vulnerability was looked up
     */
    public function __construct(public array $fixed = [], public array $warnings = [], public bool $complete = true) {}
}
