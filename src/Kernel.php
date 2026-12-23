<?php

declare(strict_types=1);

namespace TrivyForLaravel;

use TrivyForLaravel\Ubuntu\Tracker;

final readonly class Kernel
{
    private const string PACKAGE = '/^linux-(?:image(?:-unsigned)?|modules(?:-extra)?|headers|tools)-(\d+\.\d+\.\d+\S*?)(?:-common(?:-rt)?)?$/D';

    public function __construct(private string $running, private string $build = '') {}

    /**
     * @return list<Finding>
     */
    public function relevant(Scan $scan): array
    {
        if (! $this->isInstalled($scan)) {
            return $scan->findings;
        }

        return array_values(array_filter(
            $scan->findings,
            fn (Finding $finding): bool => ! $this->isOfAnotherKernel($finding->package),
        ));
    }

    public function installed(Scan $scan): ?RunningKernel
    {
        $modules = $scan->kernelPackages["linux-modules-{$this->running}"] ?? null;

        if ($modules === null
            || ! $this->isInstalled($scan)
            || preg_match('/^(\d+\.\d+\.\d+-\d+)-[a-z]/', $this->running, $release) !== 1
            || preg_match('/^#(\d[\d.~]*)-Ubuntu /', $this->build, $upload) !== 1
            || $modules->version !== "{$release[1]}.{$upload[1]}") {
            return null;
        }

        return new RunningKernel($scan->system, $modules->source, $modules->version, array_keys(array_filter(
            $scan->kernelPackages,
            static fn (KernelPackage $package): bool => $package->source === $modules->source,
        )));
    }

    public function isUnrecognised(Scan $scan): bool
    {
        return preg_grep('/^linux-image-/', array_keys($scan->packages)) !== []
            && (Tracker::covers($scan->system) ? $this->installed($scan) === null : ! $this->isInstalled($scan));
    }

    private function isInstalled(Scan $scan): bool
    {
        return isset($scan->packages["linux-image-{$this->running}"]) || isset($scan->packages["linux-image-unsigned-{$this->running}"]);
    }

    private function isOfAnotherKernel(string $package): bool
    {
        return preg_match(self::PACKAGE, $package, $matches) === 1
            && ! str_starts_with("{$this->running}-", "{$matches[1]}-")
            && ! str_starts_with("{$matches[1]}-", "{$this->running}-");
    }
}
