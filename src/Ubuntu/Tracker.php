<?php

declare(strict_types=1);

namespace TrivyForLaravel\Ubuntu;

use GuzzleHttp\Utils;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Pool;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Carbon;
use Illuminate\Support\Sleep;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;
use Throwable;
use TrivyForLaravel\RunningKernel;

final readonly class Tracker
{
    public const int LONGEST_SECONDS = self::MOST_SECONDS + self::TIMEOUT_SECONDS;

    private const array RELEASES = ['ubuntu 24.04' => 'noble'];

    private const string URL = 'https://git.launchpad.net/ubuntu-cve-tracker/plain/active/';

    private const int MOST_SECONDS = 120;

    private const int TIMEOUT_SECONDS = 10;

    private const int AT_ONCE = 4;

    private const int MOST_FAILED_BATCHES = 3;

    private const int PAUSE_SECONDS = 5;

    private const int MOST_BYTES = 2_000_000;

    private const int FIXED_HOURS = 7 * 24;

    private const int SPREAD_HOURS = 3 * 24;

    private const int OPEN_HOURS = 60;

    public function __construct(private Factory $http, private string $directory) {}

    public static function covers(string $system): bool
    {
        return isset(self::RELEASES[$system]);
    }

    /**
     * @param  array<string>  $vulnerabilities
     */
    public function check(RunningKernel $kernel, array $vulnerabilities): Verdict
    {
        $release = self::RELEASES[$kernel->system] ?? null;

        if ($release === null || $vulnerabilities === []) {
            return new Verdict;
        }

        $installed = Version::read($kernel->version);
        $vulnerabilities = array_values(array_unique(array_filter(
            $vulnerabilities,
            static fn (string $id): bool => preg_match('/^CVE-\d{4}-\d{4,19}$/D', $id) === 1,
        )));

        if ($installed === null || $vulnerabilities === [] || preg_match('/^linux(?:-[a-z0-9.+-]+)?$/D', $kernel->source) !== 1) {
            return new Verdict([], ['the vulnerabilities of the running kernel cannot be looked up in the Ubuntu CVE tracker, so they still count'], false);
        }

        $key = "{$release}_{$kernel->source}";
        $answers = $this->remembered();
        $due = array_values(array_filter(
            $vulnerabilities,
            fn (string $id): bool => ! $this->isFresh("{$id} {$key}", $answers["{$id} {$key}"] ?? null, $installed, $kernel->version),
        ));
        $order = static fn (string $id): array => [$answers["{$id} {$key}"]->failed ?? false, $answers["{$id} {$key}"]->time ?? 0];
        usort($due, static fn (string $one, string $other): int => $order($one) <=> $order($other));
        $asked = $this->lookUp($due, $key, $kernel->version);
        $found = array_filter($asked, static fn (Answer $answer): bool => ! $answer->failed);
        $answers = [...$answers, ...$asked];
        $current = array_diff($vulnerabilities, array_filter($due, static fn (string $id): bool => ! isset($found["{$id} {$key}"])));
        $fixed = array_filter($current, fn (string $id): bool => $this->isFixed($answers["{$id} {$key}"], $installed));
        $missing = array_filter($current, static fn (string $id): bool => ! $answers["{$id} {$key}"]->exists);
        $failed = count($due) - count($found);

        return new Verdict(array_values($fixed), array_values(array_filter([
            $failed > 0 ? "{$failed} of ".count($due).' lookups in the Ubuntu CVE tracker failed or were not made, so those vulnerabilities still count' : '',
            $missing !== [] ? count($missing).' not found in the Ubuntu CVE tracker, so they still count' : '',
            $asked !== [] && ! $this->remember($answers) ? 'the answers of the Ubuntu CVE tracker could not be saved in the cache directory' : '',
        ])), $failed === 0);
    }

    private function isFixed(Answer $answer, Version $installed): bool
    {
        return Version::read($answer->fix)?->isAtMost($installed) === true;
    }

    private function isFresh(string $name, ?Answer $answer, Version $installed, string $version): bool
    {
        if ($answer === null || $answer->failed) {
            return false;
        }

        return $this->isFixed($answer, $installed)
            ? $answer->isYoungerThan(self::FIXED_HOURS - crc32("{$name} {$answer->time}") % self::SPREAD_HOURS)
            : $answer->installed === $version && $answer->isYoungerThan(self::OPEN_HOURS);
    }

    /**
     * @param  list<string>  $vulnerabilities
     * @return array<string, Answer>
     */
    private function lookUp(array $vulnerabilities, string $key, string $installed): array
    {
        $deadline = Carbon::now()->addSeconds(self::MOST_SECONDS);
        $connections = Utils::chooseHandler();
        $answers = [];
        $failedBatches = 0;

        foreach (array_chunk($vulnerabilities, self::AT_ONCE) as $ids) {
            if ($failedBatches > 0) {
                Sleep::for($failedBatches * self::PAUSE_SECONDS)->seconds();
            }

            if (Carbon::now()->greaterThanOrEqualTo($deadline)) {
                break;
            }

            $responses = $this->download($ids, $connections);
            $failed = 0;

            foreach ($ids as $id) {
                $answer = $this->read($responses[$id] ?? null, $id, $key, $installed);

                $failed += $answer === null ? 1 : 0;
                $answers["{$id} {$key}"] = $answer ?? new Answer('', $installed, Carbon::now()->getTimestamp(), failed: true);
            }

            $failedBatches = $failed === count($ids) ? $failedBatches + 1 : 0;

            if ($failedBatches === self::MOST_FAILED_BATCHES) {
                break;
            }
        }

        return $answers;
    }

    /**
     * @param  list<string>  $ids
     * @return array<array-key, mixed>
     */
    private function download(array $ids, callable $connections): array
    {
        try {
            return $this->http->pool(static function (Pool $pool) use ($ids, $connections): void {
                foreach ($ids as $id) {
                    $pool->as($id)
                        ->setHandler($connections)
                        ->withUserAgent('trivy-for-laravel')
                        ->withoutRedirecting()
                        ->withOptions([
                            'sink' => fopen('php://temp/maxmemory:'.self::MOST_BYTES, 'w+'),
                            'on_headers' => self::refuseHugeFile(...),
                        ])
                        ->connectTimeout(5)
                        ->timeout(self::TIMEOUT_SECONDS)
                        ->get(self::URL.$id);
                }
            });
        } catch (Throwable) {
            return [];
        }
    }

    private static function refuseHugeFile(ResponseInterface $response): void
    {
        if ((int) $response->getHeaderLine('Content-Length') > self::MOST_BYTES) {
            throw new RuntimeException('The file is too large.');
        }
    }

    private function read(mixed $response, string $id, string $key, string $installed): ?Answer
    {
        if (! $response instanceof Response) {
            return null;
        }

        if ($response->status() === 404) {
            return new Answer('', $installed, Carbon::now()->getTimestamp(), false);
        }

        if ($response->status() !== 200 || $response->toPsrResponse()->getBody()->getSize() > self::MOST_BYTES) {
            return null;
        }

        $body = $response->body();

        if (preg_match_all('/^Candidate:(.*)$/m', $body, $candidates) !== 1
            || trim($candidates[1][0]) !== $id
            || preg_match_all('/^'.preg_quote($key, '/').':(.*)$/m', $body, $statuses) > 1) {
            return null;
        }

        $fix = preg_match('/^(?:pending|released) \(([^\s()]+)\)$/D', trim($statuses[1][0] ?? ''), $status) === 1 ? $status[1] : '';

        return new Answer(Version::read($fix) === null ? '' : $fix, $installed, Carbon::now()->getTimestamp());
    }

    /**
     * @return array<string, Answer>
     */
    private function remembered(): array
    {
        try {
            $rows = json_decode((string) @file_get_contents($this->file(), length: self::MOST_BYTES), true);
        } catch (Throwable) {
            return [];
        }

        $answers = [];

        foreach (is_array($rows) ? $rows : [] as $name => $row) {
            $answer = Answer::fromArray($row);

            if ($answer?->isYoungerThan(self::FIXED_HOURS) === true) {
                $answers[(string) $name] = $answer;
            }
        }

        return $answers;
    }

    /**
     * @param  array<string, Answer>  $answers
     */
    private function remember(array $answers): bool
    {
        try {
            $temporary = "{$this->file()}.new";

            return (is_dir($this->directory) || @mkdir($this->directory, 0755, true))
                && @file_put_contents($temporary, json_encode($answers, JSON_THROW_ON_ERROR)) !== false
                && @rename($temporary, $this->file());
        } catch (Throwable) {
            return false;
        }
    }

    private function file(): string
    {
        return "{$this->directory}/ubuntu-cve-tracker.json";
    }
}
