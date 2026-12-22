<?php

declare(strict_types=1);

namespace TrivyForLaravel\Targets;

use TrivyForLaravel\Exceptions\InvalidConfiguration;
use TrivyForLaravel\Exceptions\ScanIncomplete;
use TrivyForLaravel\Outcome;
use TrivyForLaravel\Section;
use TrivyForLaravel\Trivy;

abstract readonly class Target
{
    protected function __construct(public string $name) {}

    /**
     * @throws ScanIncomplete
     */
    abstract public function scan(Trivy $trivy): Outcome;

    /**
     * @throws InvalidConfiguration
     */
    public static function read(Section $settings): self
    {
        return match ($settings->text('type')) {
            'rootfs' => RootfsTarget::read($settings),
            'image' => ImageTarget::read($settings),
            default => throw $settings->invalid('type', '"rootfs" or "image"'),
        };
    }
}
