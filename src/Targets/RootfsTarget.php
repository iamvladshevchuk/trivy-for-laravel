<?php

declare(strict_types=1);

namespace TrivyForLaravel\Targets;

use TrivyForLaravel\Exceptions\ScanIncomplete;
use TrivyForLaravel\Finding;
use TrivyForLaravel\Kernel;
use TrivyForLaravel\Outcome;
use TrivyForLaravel\Programs\Program;
use TrivyForLaravel\Programs\Programs;
use TrivyForLaravel\Section;
use TrivyForLaravel\Trivy;

final readonly class RootfsTarget extends Target
{
    private const array COMPILED_BINARIES = ['gobinary', 'rustbinary'];

    /**
     * @param  list<Program>  $programs
     * @param  list<string>  $packageTypes
     * @param  list<string>  $skippedDirectories
     * @param  list<string>  $skippedFiles
     */
    private function __construct(
        string $name,
        array $programs,
        private string $path,
        private array $packageTypes,
        private array $skippedDirectories,
        private array $skippedFiles,
    ) {
        parent::__construct($name, $programs);
    }

    public static function read(Section $settings): self
    {
        $settings->allow(['type', 'name', 'path', 'pkg_types', 'skip_dirs', 'skip_files', 'programs']);
        $path = $settings->text('path', '~^/~', 'an absolute path');
        $packageTypes = $settings->texts('pkg_types');

        if (array_diff($packageTypes, ['os', 'library']) !== []) {
            throw $settings->invalid('pkg_types', 'a list of "os" and "library"');
        }

        return new self(
            $settings->text('name'),
            self::programs($settings, $path === '/' ? [Program::Php] : [], 'a list of "php", for the path "/" only'),
            $path,
            $packageTypes,
            $settings->texts('skip_dirs'),
            $settings->texts('skip_files'),
        );
    }

    public function scan(Trivy $trivy, Programs $programs, Kernel $kernel): Outcome
    {
        $findings = [];
        $failures = [];
        $incomplete = [];
        $notes = [];
        $releases = 0;

        try {
            $findings = $kernel->relevant($trivy->scan($this->name, 'rootfs', [
                ...array_map(static fn (string $type): string => "--pkg-types={$type}", $this->packageTypes),
                ...array_map(static fn (string $directory): string => "--skip-dirs={$directory}", $this->skippedDirectories),
                ...array_map(static fn (string $file): string => "--skip-files={$file}", $this->skippedFiles),
            ], $this->path, $this->packageTypes === [] || in_array('os', $this->packageTypes, true)));
        } catch (ScanIncomplete $exception) {
            $failures[] = $exception;
            $incomplete[] = 'scan failed';
        }

        foreach ($this->programs as $program) {
            $check = $programs->check($this->name, $program);
            $findings = [...$findings, ...$check->known ?? []];
            $failures = [...$failures, ...$check->failures];
            $incomplete = [...$incomplete, ...$check->incomplete()];
            $notes = [...$notes, ...$check->notes()];
            $releases += $check->release?->isBehind() === true ? 1 : 0;
        }

        $fixable = count(self::vulnerabilities(array_filter(
            $findings,
            static fn (Finding $finding): bool => $finding->fixed && ! in_array($finding->type, self::COMPILED_BINARIES, true),
        )));

        return new Outcome($this->name, $fixable + $releases, count(self::vulnerabilities($findings)) - $fixable, $notes, $failures, $incomplete);
    }
}
