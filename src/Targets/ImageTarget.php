<?php

declare(strict_types=1);

namespace TrivyForLaravel\Targets;

use TrivyForLaravel\Finding;
use TrivyForLaravel\Outcome;
use TrivyForLaravel\Section;
use TrivyForLaravel\Trivy;

final readonly class ImageTarget extends Target
{
    private const string REFERENCE = '~^\w[\w.:/@-]*$~D';

    private function __construct(string $name, private string $image, private string $candidate)
    {
        parent::__construct($name);
    }

    public static function read(Section $settings): self
    {
        $settings->allow(['type', 'name', 'image', 'candidate']);

        return new self(
            $settings->text('name'),
            $settings->text('image', self::REFERENCE, 'an image reference'),
            $settings->text('candidate', self::REFERENCE, 'an image reference'),
        );
    }

    /**
     * Counts are compared, not places: the OS result is named after the image, library paths contain versions, and one
     * package can sit in several binaries.
     */
    public function scan(Trivy $trivy): Outcome
    {
        $current = $this->count($trivy, $this->name, $this->image);

        if ($current === []) {
            return Outcome::complete($this->name, 0, 0);
        }

        $candidate = $this->count($trivy, "{$this->name} candidate", $this->candidate);
        $fixable = 0;

        foreach ($current as $finding => $count) {
            $fixable += max(0, $count - ($candidate[$finding] ?? 0));
        }

        return Outcome::complete($this->name, $fixable, array_sum($current) - $fixable);
    }

    /**
     * @return array<string, int>
     */
    private function count(Trivy $trivy, string $subject, string $image): array
    {
        return array_count_values(array_map(
            static fn (Finding $finding): string => "{$finding->vulnerability} {$finding->package}",
            $trivy->scan($subject, 'image', ['--image-src=remote'], $image),
        ));
    }
}
