<?php

declare(strict_types=1);

namespace TrivyForLaravel;

final readonly class RunningKernel
{
    /**
     * @param  list<string>  $packages
     */
    public function __construct(
        public string $system,
        public string $source,
        public string $version,
        private array $packages,
    ) {}

    public function has(Finding $finding): bool
    {
        return $finding->version === $this->version && $this->isBuiltWith($finding);
    }

    public function isBuiltWith(Finding $finding): bool
    {
        return $finding->type === 'ubuntu' && in_array($finding->package, $this->packages, true);
    }
}
