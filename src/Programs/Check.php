<?php

declare(strict_types=1);

namespace TrivyForLaravel\Programs;

use TrivyForLaravel\Exceptions\ScanIncomplete;
use TrivyForLaravel\Finding;

final readonly class Check
{
    /**
     * @param  list<Finding>|null  $known
     * @param  list<ScanIncomplete>  $failures
     */
    public function __construct(
        public Program $program,
        public ?array $known,
        public ?Release $release,
        public array $failures,
    ) {}

    public function count(): int
    {
        return count($this->known ?? []) + ($this->release?->isBehind() === true ? 1 : 0);
    }

    public function needsCandidate(): bool
    {
        return $this->count() > 0 || ($this->program === Program::Mysql && $this->release !== null);
    }

    /**
     * @return list<string>
     */
    public function notes(): array
    {
        return $this->release?->isBehind() === true ? [$this->release->note($this->program)] : [];
    }

    /**
     * @return list<string>
     */
    public function incomplete(): array
    {
        return $this->failures === [] ? [] : ["{$this->program->label()} check incomplete"];
    }
}
