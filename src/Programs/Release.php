<?php

declare(strict_types=1);

namespace TrivyForLaravel\Programs;

final readonly class Release
{
    /**
     * @param  list<string>  $securityReleases  Newer ones in the same line, newest first
     */
    public function __construct(
        private string $version,
        private string $line,
        private bool $supported,
        private array $securityReleases,
        private bool $everyReleaseIsSecurity = false,
    ) {}

    public function withCandidate(string $version): self
    {
        $newest = $this->securityReleases[0] ?? $this->version;

        return str_starts_with($version, "{$this->line}.") && version_compare($version, $newest, '>')
            ? new self($this->version, $this->line, $this->supported, [$version, ...$this->securityReleases], $this->everyReleaseIsSecurity)
            : $this;
    }

    public function isBehind(): bool
    {
        return ! $this->supported || $this->securityReleases !== [];
    }

    public function isFixedBy(self $candidate): bool
    {
        if (! $this->isBehind()) {
            return false;
        }

        if (! $this->supported && $candidate->supported) {
            return true;
        }

        $isNewer = version_compare($candidate->version, $this->version, '>');

        if ($candidate->line !== $this->line) {
            return $isNewer && ! $candidate->isBehind();
        }

        if ($this->securityReleases === []) {
            return false;
        }

        return $this->everyReleaseIsSecurity
            ? $isNewer
            : version_compare($candidate->version, $this->securityReleases[array_key_last($this->securityReleases)], '>=');
    }

    public function note(Program $program): string
    {
        return $this->supported
            ? "{$program->label()} {$this->securityReleases[0]} is out"
            : "{$program->label()} {$this->line} is unsupported";
    }
}
