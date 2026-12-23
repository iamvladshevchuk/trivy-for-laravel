<?php

declare(strict_types=1);

namespace TrivyForLaravel\Targets;

use TrivyForLaravel\Exceptions\InvalidConfiguration;
use TrivyForLaravel\Exceptions\ScanIncomplete;
use TrivyForLaravel\Finding;
use TrivyForLaravel\Kernel;
use TrivyForLaravel\Outcome;
use TrivyForLaravel\Programs\Program;
use TrivyForLaravel\Programs\Programs;
use TrivyForLaravel\Section;
use TrivyForLaravel\Trivy;

abstract readonly class Target
{
    /**
     * @param  list<Program>  $programs
     */
    protected function __construct(public string $name, public array $programs) {}

    /**
     * @throws ScanIncomplete
     */
    abstract public function scan(Trivy $trivy, Programs $programs, Kernel $kernel): Outcome;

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

    /**
     * @param  list<Program>  $allowed
     * @return list<Program>
     */
    protected static function programs(Section $settings, array $allowed, string $expected): array
    {
        $programs = [];

        foreach (array_unique($settings->texts('programs')) as $name) {
            $program = Program::tryFrom($name);
            $programs[] = in_array($program, $allowed, true) ? $program : throw $settings->invalid('programs', $expected);
        }

        return $programs;
    }

    /**
     * @param  array<Finding>  $findings
     * @return array<string>
     */
    protected static function vulnerabilities(array $findings): array
    {
        return array_unique(array_column($findings, 'vulnerability'));
    }
}
