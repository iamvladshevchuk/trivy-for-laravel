<?php

declare(strict_types=1);

namespace TrivyForLaravel\Targets;

use TrivyForLaravel\Finding;
use TrivyForLaravel\Outcome;
use TrivyForLaravel\Programs\Program;
use TrivyForLaravel\Programs\Programs;
use TrivyForLaravel\Section;
use TrivyForLaravel\Trivy;

final readonly class ImageTarget extends Target
{
    private const string REFERENCE = '~^\w[\w.:/@-]*$~D';

    /**
     * @param  list<Program>  $programs
     */
    private function __construct(string $name, array $programs, private string $image, private string $candidate)
    {
        parent::__construct($name, $programs);
    }

    public static function read(Section $settings): self
    {
        $settings->allow(['type', 'name', 'image', 'candidate', 'programs']);

        return new self(
            $settings->text('name'),
            self::programs($settings, [Program::Redis, Program::Mysql, Program::Chrome], 'a list of "redis", "mysql" and "chrome"'),
            $settings->text('image', self::REFERENCE, 'an image reference'),
            $settings->text('candidate', self::REFERENCE, 'an image reference'),
        );
    }

    public function scan(Trivy $trivy, Programs $programs): Outcome
    {
        $current = $trivy->scan($this->name, 'image', ['--image-src=remote'], $this->image);
        $total = count($current->findings);
        $checks = [];
        $failures = [];
        $notes = [];

        foreach ($this->programs as $program) {
            $check = $programs->check($this->name, $program, $this->image, $current->packages);
            $total += $check->count();
            $checks[] = $check;
            $failures = [...$failures, ...$check->failures];
            $notes = [...$notes, ...$check->notes()];
        }

        if ($total === 0) {
            return new Outcome($this->name, failures: $failures);
        }

        $candidate = $trivy->scan("{$this->name} candidate", 'image', ['--image-src=remote'], $this->candidate);
        $fixable = $this->gone($current->findings, $candidate->findings);

        foreach ($checks as $check) {
            if ($check->count() === 0) {
                continue;
            }

            $other = $programs->check("{$this->name} candidate", $check->program, $this->candidate, $candidate->packages);
            $failures = [...$failures, ...$other->failures];
            $fixable += $other->known === null ? 0 : $this->gone($check->known ?? [], $other->known);
            $fixable += $other->release !== null && $check->release?->isFixedBy($other->release) === true ? 1 : 0;
        }

        return new Outcome($this->name, $fixable, $total - $fixable, $notes, $failures);
    }

    /**
     * Counts are compared, not places: the OS result is named after the image, library paths contain versions, and one
     * package can sit in several binaries.
     *
     * @param  list<Finding>  $current
     * @param  list<Finding>  $candidate
     */
    private function gone(array $current, array $candidate): int
    {
        $left = $this->counts($candidate);
        $gone = 0;

        foreach ($this->counts($current) as $finding => $count) {
            $gone += max(0, $count - ($left[$finding] ?? 0));
        }

        return $gone;
    }

    /**
     * @param  list<Finding>  $findings
     * @return array<string, int>
     */
    private function counts(array $findings): array
    {
        return array_count_values(array_map(
            static fn (Finding $finding): string => "{$finding->vulnerability} {$finding->package}",
            $findings,
        ));
    }
}
