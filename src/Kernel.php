<?php

declare(strict_types=1);

namespace TrivyForLaravel;

final readonly class Kernel
{
    private const string PACKAGE = '/^linux-(?:image(?:-unsigned)?|modules(?:-extra)?|headers|tools)-(\d+\.\d+\.\d+\S*?)(?:-common(?:-rt)?)?$/D';

    public function __construct(private string $running) {}

    /**
     * @return list<Finding>
     */
    public function relevant(Scan $scan): array
    {
        if (! isset($scan->packages["linux-image-{$this->running}"]) && ! isset($scan->packages["linux-image-unsigned-{$this->running}"])) {
            return $scan->findings;
        }

        return array_values(array_filter(
            $scan->findings,
            fn (Finding $finding): bool => ! $this->isOfAnotherKernel($finding->package),
        ));
    }

    private function isOfAnotherKernel(string $package): bool
    {
        return preg_match(self::PACKAGE, $package, $matches) === 1
            && ! str_starts_with("{$this->running}-", "{$matches[1]}-")
            && ! str_starts_with("{$matches[1]}-", "{$this->running}-");
    }
}
