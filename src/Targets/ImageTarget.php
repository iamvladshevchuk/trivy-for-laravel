<?php

declare(strict_types=1);

namespace TrivyForLaravel\Targets;

use TrivyForLaravel\Exceptions\ScanIncomplete;
use TrivyForLaravel\Exclusion;
use TrivyForLaravel\Kernel;
use TrivyForLaravel\Outcome;
use TrivyForLaravel\Programs\Check;
use TrivyForLaravel\Programs\Program;
use TrivyForLaravel\Programs\Programs;
use TrivyForLaravel\Section;
use TrivyForLaravel\Trivy;
use TrivyForLaravel\Ubuntu\Tracker;

final readonly class ImageTarget extends Target
{
    private const string REFERENCE = '~^\w[\w.:/@-]*$~D';

    /**
     * @param  list<Program>  $programs
     * @param  list<Exclusion>  $exclusions
     */
    private function __construct(string $name, array $programs, array $exclusions, private string $image, private string $candidate)
    {
        parent::__construct($name, $programs, $exclusions);
    }

    public static function read(Section $settings): self
    {
        $settings->allow(['type', 'name', 'image', 'candidate', 'programs', 'exceptions']);

        return new self(
            $settings->text('name'),
            self::programs($settings, [Program::Redis, Program::Mysql, Program::Chrome], 'a list of "redis", "mysql" and "chrome"'),
            self::exclusions($settings),
            $settings->text('image', self::REFERENCE, 'an image reference'),
            $settings->text('candidate', self::REFERENCE, 'an image reference'),
        );
    }

    public function scan(Trivy $trivy, Programs $programs, Kernel $kernel, Tracker $tracker): Outcome
    {
        $current = $trivy->scan($this->name, 'image', ['--image-src=remote'], $this->image);
        $checks = array_map(
            fn (Program $program): Check => $programs->check($this->name, $program, $this->image, $current->packages),
            $this->programs,
        );
        $subject = "{$this->name} candidate";
        $candidate = null;
        $found = $current->findings;
        $releases = 0;
        $fixedReleases = 0;
        $notes = [];
        $failures = [];
        $incomplete = [];

        if ($this->withoutExceptions($found) !== [] || array_filter($checks, static fn (Check $check): bool => $check->needsCandidate()) !== []) {
            try {
                $candidate = $trivy->scan($subject, 'image', ['--image-src=remote'], $this->candidate);
            } catch (ScanIncomplete $exception) {
                $failures[] = $exception;
                $incomplete[] = 'candidate check incomplete';
            }
        }

        $left = $candidate->findings ?? $found;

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

            $found = [...$found, ...$check->known ?? []];
            $left = [...$left, ...$other->known ?? $check->known ?? []];
            $releases += $check->release?->isBehind() === true ? 1 : 0;
            $fixedReleases += $other?->release !== null && $check->release?->isFixedBy($other->release) === true ? 1 : 0;
            $notes = [...$notes, ...$check->notes()];
            $failures = [...$failures, ...$check->failures, ...$other->failures ?? []];
            $incomplete = [...$incomplete, ...$check->incomplete(), ...$other?->incomplete() ?? []];
        }

        $vulnerabilities = self::vulnerabilities($this->withoutExceptions($found));
        $gone = count(array_diff($vulnerabilities, self::vulnerabilities($this->withoutExceptions($left))));

        return new Outcome(
            $this->name,
            $gone + $fixedReleases,
            count($vulnerabilities) - $gone + $releases - $fixedReleases,
            $notes,
            $failures,
            $incomplete,
            excepted: count(self::vulnerabilities($found)) - count($vulnerabilities),
        );
    }
}
