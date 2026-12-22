<?php

declare(strict_types=1);

namespace TrivyForLaravel\Targets;

use TrivyForLaravel\Exceptions\ScanIncomplete;
use TrivyForLaravel\Finding;
use TrivyForLaravel\Outcome;
use TrivyForLaravel\Programs\Check;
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
        $checks = array_map(
            fn (Program $program): Check => $programs->check($this->name, $program, $this->image, $current->packages),
            $this->programs,
        );
        $subject = "{$this->name} candidate";
        $candidate = null;
        $total = count($current->findings);
        $fixable = 0;
        $notes = [];
        $failures = [];
        $incomplete = [];

        if ($total > 0 || array_filter($checks, static fn (Check $check): bool => $check->needsCandidate()) !== []) {
            try {
                $candidate = $trivy->scan($subject, 'image', ['--image-src=remote'], $this->candidate);
                $fixable = $this->gone($current->findings, $candidate->findings);
            } catch (ScanIncomplete $exception) {
                $failures[] = $exception;
                $incomplete[] = 'candidate check incomplete';
            }
        }

        foreach ($checks as $check) {
            $other = null;

            if ($candidate !== null && $check->needsCandidate()) {
                try {
                    $check = $programs->withCandidate($subject, $check, $candidate->packages);
                    $other = $check->count() > 0 ? $programs->check($subject, $check->program, $this->candidate, $candidate->packages) : null;
                } catch (ScanIncomplete $exception) {
                    $other = new Check($check->program, null, null, [$exception]);
                }
            }

            $total += $check->count();
            $fixable += $other?->known === null ? 0 : $this->gone($check->known ?? [], $other->known);
            $fixable += $other?->release !== null && $check->release?->isFixedBy($other->release) === true ? 1 : 0;
            $notes = [...$notes, ...$check->notes()];
            $failures = [...$failures, ...$check->failures, ...$other->failures ?? []];
            $incomplete = [...$incomplete, ...$check->incomplete(), ...$other?->incomplete() ?? []];
        }

        return new Outcome($this->name, $fixable, $total - $fixable, $notes, $failures, $incomplete);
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
