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
    public function __construct(private string $name, private array $outcomes)
    {
        $this->fixable = array_sum(array_column($outcomes, 'fixable'));
        $this->waiting = array_sum(array_column($outcomes, 'waiting'));
        $this->complete = ! in_array(false, array_column($outcomes, 'complete'), true);
    }

    public function message(): string
    {
        $counts = $this->counts($this->fixable, $this->waiting);
        $lines = [match (true) {
            $this->fixable > 0 => "❌ {$this->name}: {$counts}",
            ! $this->complete => "❔ {$this->name}: ".implode(', ', array_filter(['scan incomplete', $counts])),
            $this->waiting > 0 => "⚠️ {$this->name}: {$counts}",
            default => "✅ {$this->name}: nothing found",
        }];

        foreach ($this->outcomes as $outcome) {
            $line = implode(', ', array_filter([
                $this->counts($outcome->fixable, $outcome->waiting).($outcome->notes === [] ? '' : ' ('.implode(', ', $outcome->notes).')'),
                $outcome->complete ? '' : ($outcome->scanned ? 'check incomplete' : 'scan failed'),
            ]));

            if ($line !== '') {
                $lines[] = "{$outcome->name}: {$line}";
            }
        }

        return implode("\n", $lines);
    }

    private function counts(int $fixable, int $waiting): string
    {
        return implode(', ', array_filter([
            $fixable > 0 ? "{$fixable} fixable" : '',
            $waiting > 0 ? "{$waiting} waiting" : '',
        ]));
    }
}
