<?php

declare(strict_types=1);

namespace TrivyForLaravel;

use TrivyForLaravel\Exceptions\ScanIncomplete;

final readonly class Outcome
{
    public bool $complete;

    /**
     * @param  list<string>  $notes
     * @param  list<ScanIncomplete>  $failures
     * @param  list<string>  $incomplete  What failed, in the words of the message
     */
    public function __construct(
        public string $name,
        public int $fixable = 0,
        public int $waiting = 0,
        public array $notes = [],
        public array $failures = [],
        public array $incomplete = [],
    ) {
        $this->complete = $failures === [];
    }
}
