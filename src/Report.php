<?php

declare(strict_types=1);

namespace TrivyForLaravel;

final readonly class Report
{
    private int $fixable;

    private int $waiting;

    public bool $complete;

    /**
     * @param  list<Outcome>  $outcomes
     */
    public function __construct(private array $outcomes)
    {
        $this->fixable = array_sum(array_column($outcomes, 'fixable'));
        $this->waiting = array_sum(array_column($outcomes, 'waiting'));
        $this->complete = ! in_array(false, array_column($outcomes, 'complete'), true);
    }

    public function console(): string
    {
        $lines = ["{$this->icon()} {$this->headline()}"];

        foreach ($this->outcomes as $outcome) {
            $line = $this->line($outcome, $outcome->notes);

            if ($line !== '') {
                $lines[] = "{$outcome->name}: {$line}";
            }
        }

        return implode("\n", $lines);
    }

    public function html(): string
    {
        $headline = "{$this->icon()} <b>".e($this->headline()).'</b>';
        $lines = [];

        foreach ($this->outcomes as $outcome) {
            $line = $this->line($outcome);

            if ($line !== '') {
                $lines[] = '<b>'.e($outcome->name).':</b> '.e($line);
            }
        }

        return $lines === [] ? $headline : "{$headline}\n\n<blockquote>".implode("\n", $lines).'</blockquote>';
    }

    private function icon(): string
    {
        return match (true) {
            $this->fixable > 0 => '❌',
            ! $this->complete => '❔',
            $this->waiting > 0 => '⚠️',
            default => '✅',
        };
    }

    private function headline(): string
    {
        $counts = $this->counts($this->fixable, $this->waiting);

        return match (true) {
            $this->fixable > 0 => $counts,
            ! $this->complete => implode(', ', array_filter(['scan incomplete', $counts])),
            $this->waiting > 0 => $counts,
            default => 'No high or critical vulnerabilities',
        };
    }

    /**
     * @param  list<string>  $notes
     */
    private function line(Outcome $outcome, array $notes = []): string
    {
        return implode(', ', array_filter([
            $this->counts($outcome->fixable, $outcome->waiting).($notes === [] ? '' : ' ('.implode(', ', $notes).')'),
            ...array_unique($outcome->incomplete),
        ]));
    }

    private function counts(int $fixable, int $waiting): string
    {
        return implode(', ', array_filter([
            $fixable > 0 ? "{$fixable} fixable" : '',
            $waiting > 0 ? "{$waiting} waiting" : '',
        ]));
    }
}
