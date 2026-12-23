<?php

declare(strict_types=1);

namespace TrivyForLaravel;

final readonly class Report
{
    private int $fixable;

    private int $waiting;

    private int $ruledOut;

    public bool $complete;

    /**
     * @param  list<Outcome>  $outcomes
     */
    public function __construct(private array $outcomes)
    {
        $this->fixable = array_sum(array_column($outcomes, 'fixable'));
        $this->waiting = array_sum(array_column($outcomes, 'waiting'));
        $this->ruledOut = array_sum(array_map(static fn (Outcome $outcome): int => $outcome->ruledOut(), $outcomes));
        $this->complete = ! in_array(false, array_column($outcomes, 'complete'), true);
    }

    public function console(): string
    {
        $lines = ["{$this->icon()} {$this->headline()}"];

        foreach ($this->outcomes as $outcome) {
            $line = $this->line($outcome, $this->split($outcome), $outcome->notes);

            if ($line !== '') {
                $lines[] = "{$outcome->name}: {$line}";
            }
        }

        return implode("\n", $lines);
    }

    public function html(): string
    {
        $lines = [];

        foreach ($this->outcomes as $outcome) {
            $line = $this->line($outcome);

            if ($line !== '') {
                $lines[] = '<b>'.e($outcome->name).':</b> '.e($line);
            }
        }

        $message = $this->message($lines);

        for ($kept = count($lines) - 1; $kept >= 0 && $this->length($message) > Telegram::MOST_CHARACTERS; $kept--) {
            $message = $this->message([...array_slice($lines, 0, $kept), '… and '.(count($lines) - $kept).' more']);
        }

        return $message;
    }

    /**
     * @param  list<string>  $lines
     */
    private function message(array $lines): string
    {
        $headline = "{$this->icon()} <b>".e($this->headline()).'</b>';

        return $lines === [] ? $headline : "{$headline}\n\n<blockquote>".implode("\n", $lines).'</blockquote>';
    }

    private function length(string $html): int
    {
        return intdiv(strlen(mb_convert_encoding($html, 'UTF-16LE', 'UTF-8')), 2);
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
        $ruledOut = $this->ruledOut > 0 ? " ({$this->ruledOut} ruled out)" : '';

        return match (true) {
            $this->fixable > 0 => $counts,
            ! $this->complete => implode(', ', array_filter(['scan incomplete', $counts])),
            $this->waiting > 0 => $counts,
            default => 'No high or critical vulnerabilities',
        }.$ruledOut;
    }

    /**
     * @param  list<string>  $notes
     */
    private function line(Outcome $outcome, string $split = '', array $notes = []): string
    {
        $counts = $this->counts($outcome->fixable, $outcome->waiting);
        $ruledOut = $outcome->ruledOut() > 0 ? "{$outcome->ruledOut()} ruled out{$split}" : '';

        return implode(', ', array_filter([
            implode(' ', array_filter([
                $counts === '' || $ruledOut === '' ? $counts.$ruledOut : "{$counts} ({$ruledOut})",
                $notes === [] ? '' : '('.implode(', ', $notes).')',
            ])),
            ...array_unique($outcome->incomplete),
        ]));
    }

    private function split(Outcome $outcome): string
    {
        return ': '.implode(', ', array_filter([
            $outcome->alreadyFixed > 0 ? "{$outcome->alreadyFixed} already fixed" : '',
            $outcome->excepted > 0 ? "{$outcome->excepted} by exception" : '',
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
