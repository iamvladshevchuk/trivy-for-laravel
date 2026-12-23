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
     * @param  list<string>  $incomplete  What failed or could not be checked, in the words of the message
     * @param  list<string>  $warnings  For the console only
     */
    public function __construct(
        public string $name,
        public int $fixable = 0,
        public int $waiting = 0,
        public array $notes = [],
        public array $failures = [],
        public array $incomplete = [],
        public int $alreadyFixed = 0,
        public int $excepted = 0,
        public array $warnings = [],
    ) {
        $this->complete = $failures === [];
    }

    public function ruledOut(): int
    {
        return $this->alreadyFixed + $this->excepted;
    }
}
