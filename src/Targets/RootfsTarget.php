<?php

declare(strict_types=1);

namespace TrivyForLaravel\Targets;

use TrivyForLaravel\Exceptions\ScanIncomplete;
use TrivyForLaravel\Exclusion;
use TrivyForLaravel\Finding;
use TrivyForLaravel\Kernel;
use TrivyForLaravel\Outcome;
use TrivyForLaravel\Programs\Program;
use TrivyForLaravel\Programs\Programs;
use TrivyForLaravel\RunningKernel;
use TrivyForLaravel\Section;
use TrivyForLaravel\Trivy;
use TrivyForLaravel\Ubuntu\Tracker;
use TrivyForLaravel\Ubuntu\Verdict;

final readonly class RootfsTarget extends Target
{
    private const array COMPILED_BINARIES = ['gobinary', 'rustbinary'];

    /**
     * @param  list<Program>  $programs
     * @param  list<Exclusion>  $exclusions
     * @param  list<string>  $packageTypes
     * @param  list<string>  $skippedDirectories
     * @param  list<string>  $skippedFiles
     */
    private function __construct(
        string $name,
        array $programs,
        array $exclusions,
        private string $path,
        private array $packageTypes,
        private array $skippedDirectories,
        private array $skippedFiles,
    ) {
        parent::__construct($name, $programs, $exclusions);
    }

    public static function read(Section $settings): self
    {
        $settings->allow(['type', 'name', 'path', 'pkg_types', 'skip_dirs', 'skip_files', 'programs', 'exceptions']);
        $path = $settings->text('path', '~^/~', 'an absolute path');
        $packageTypes = $settings->texts('pkg_types');

        if (array_diff($packageTypes, ['os', 'library']) !== []) {
            throw $settings->invalid('pkg_types', 'a list of "os" and "library"');
        }

        return new self(
            $settings->text('name'),
            self::programs($settings, $path === '/' ? [Program::Php] : [], 'a list of "php", for the path "/" only'),
            self::exclusions($settings),
            $path,
            $packageTypes,
            $settings->texts('skip_dirs'),
            $settings->texts('skip_files'),
        );
    }

    public function scan(Trivy $trivy, Programs $programs, Kernel $kernel, Tracker $tracker): Outcome
    {
        $findings = [];
        $running = null;
        $failures = [];
        $incomplete = [];
        $notes = [];
        $releases = 0;

        try {
            $scan = $trivy->scan($this->name, 'rootfs', [
                ...array_map(static fn (string $type): string => "--pkg-types={$type}", $this->packageTypes),
                ...array_map(static fn (string $directory): string => "--skip-dirs={$directory}", $this->skippedDirectories),
                ...array_map(static fn (string $file): string => "--skip-files={$file}", $this->skippedFiles),
            ], $this->path, $this->packageTypes === [] || in_array('os', $this->packageTypes, true));
            $findings = $kernel->relevant($scan);
            $running = $kernel->installed($scan);
            $notRunning = count(self::vulnerabilities($scan->findings)) - count(self::vulnerabilities($findings));

            if ($notRunning > 0) {
                $notes[] = "{$notRunning} only in kernels that are not running";
            }

            if ($kernel->isUnrecognised($scan)) {
                $incomplete[] = 'running kernel not recognised';
            }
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

        $applying = $this->withoutExceptions($findings);
        $verdict = $running === null ? new Verdict : $this->ruleOut($running, $tracker, $applying);
        $left = array_filter($applying, static fn (Finding $finding): bool => ! in_array($finding->vulnerability, $verdict->fixed, true));
        $fixable = count(self::vulnerabilities(array_filter(
            $left,
            static fn (Finding $finding): bool => $finding->fixed && ! in_array($finding->type, self::COMPILED_BINARIES, true),
        )));

        return new Outcome(
            $this->name,
            $fixable + $releases,
            count(self::vulnerabilities($left)) - $fixable,
            $notes,
            $failures,
            $verdict->complete ? $incomplete : [...$incomplete, 'fix check incomplete'],
            count($verdict->fixed),
            count(self::vulnerabilities($findings)) - count(self::vulnerabilities($applying)),
            $verdict->warnings,
        );
    }

    /**
     * @param  list<Finding>  $findings
     */
    private function ruleOut(RunningKernel $kernel, Tracker $tracker, array $findings): Verdict
    {
        if (! Tracker::covers($kernel->system)) {
            return new Verdict;
        }

        $having = static fn (callable $condition): array => self::vulnerabilities(array_filter($findings, $condition));
        $unfixed = array_diff($having($kernel->isBuiltWith(...)), $having(static fn (Finding $finding): bool => $finding->fixed));
        $provable = array_diff($unfixed, $having(static fn (Finding $finding): bool => ! $kernel->has($finding)));
        $expected = $provable === [] ? $unfixed : array_diff($unfixed, $having(static fn (Finding $finding): bool => ! $kernel->isBuiltWith($finding)));
        $skipped = count(array_diff($expected, $provable));
        $verdict = $tracker->check($kernel, $provable);

        return $skipped === 0 ? $verdict : new Verdict($verdict->fixed, [
            ...$verdict->warnings,
            "{$skipped} not looked up in the Ubuntu CVE tracker, because a package of another version or source has them too, so they still count",
        ], false);
    }
}
