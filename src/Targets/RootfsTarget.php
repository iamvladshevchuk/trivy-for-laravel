<?php

declare(strict_types=1);

namespace TrivyForLaravel\Targets;

use TrivyForLaravel\Finding;
use TrivyForLaravel\Outcome;
use TrivyForLaravel\Section;
use TrivyForLaravel\Trivy;

final readonly class RootfsTarget extends Target
{
    private const array COMPILED_BINARIES = ['gobinary', 'rustbinary'];

    /**
     * @param  list<string>  $packageTypes
     * @param  list<string>  $skippedDirectories
     * @param  list<string>  $skippedFiles
     */
    private function __construct(
        string $name,
        private string $path,
        private array $packageTypes,
        private array $skippedDirectories,
        private array $skippedFiles,
    ) {
        parent::__construct($name);
    }

    public static function read(Section $settings): self
    {
        $settings->allow(['type', 'name', 'path', 'pkg_types', 'skip_dirs', 'skip_files']);
        $packageTypes = $settings->texts('pkg_types');

        if (array_diff($packageTypes, ['os', 'library']) !== []) {
            throw $settings->invalid('pkg_types', 'a list of "os" and "library"');
        }

        return new self(
            $settings->text('name'),
            $settings->text('path', '~^/~', 'an absolute path'),
            $packageTypes,
            $settings->texts('skip_dirs'),
            $settings->texts('skip_files'),
        );
    }

    public function scan(Trivy $trivy): Outcome
    {
        $findings = $trivy->scan($this->name, 'rootfs', [
            ...array_map(static fn (string $type): string => "--pkg-types={$type}", $this->packageTypes),
            ...array_map(static fn (string $directory): string => "--skip-dirs={$directory}", $this->skippedDirectories),
            ...array_map(static fn (string $file): string => "--skip-files={$file}", $this->skippedFiles),
        ], $this->path, $this->packageTypes === [] || in_array('os', $this->packageTypes, true));

        $fixable = count(array_filter(
            $findings,
            static fn (Finding $finding): bool => $finding->fixed && ! in_array($finding->type, self::COMPILED_BINARIES, true),
        ));

        return Outcome::complete($this->name, $fixable, count($findings) - $fixable);
    }
}
