<?php

declare(strict_types=1);

namespace TrivyForLaravel;

use DateInterval;
use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Console\Isolatable;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Http\Client\Factory as Http;
use Illuminate\Process\Factory as Process;
use RuntimeException;
use Throwable;
use TrivyForLaravel\Exceptions\InvalidConfiguration;
use TrivyForLaravel\Exceptions\MessageNotSent;
use TrivyForLaravel\Exceptions\ScanIncomplete;
use TrivyForLaravel\Programs\Nvd;
use TrivyForLaravel\Programs\Programs;
use TrivyForLaravel\Programs\Releases;
use TrivyForLaravel\Programs\Web;
use TrivyForLaravel\Targets\Target;
use TrivyForLaravel\Ubuntu\Tracker;

final class ReportCommand extends Command implements Isolatable
{
    public const string HTTP = 'trivy-for-laravel.http';

    protected $signature = 'trivy:report';

    protected $description = 'Scan every configured target with Trivy and send one Telegram message';

    protected $isolated = true;

    protected $isolatedExitCode = self::FAILURE;

    public function handle(Repository $config, Process $process, ExceptionHandler $exceptions): int
    {
        try {
            $settings = Settings::read($config);
        } catch (InvalidConfiguration $exception) {
            return $this->failWith($exception, $exceptions);
        }

        /** @var Http $http */
        $http = $this->laravel->make(self::HTTP);
        $web = new Web($http);
        $trivy = new Trivy($process, $settings->binary, $settings->cacheDirectory, $settings->timeout);
        $programs = new Programs($trivy, new Nvd($web), new Releases($web));
        $kernel = $this->laravel->make(Kernel::class);
        $tracker = new Tracker($http, "{$settings->cacheDirectory}/trivy-for-laravel");
        $outcomes = [];

        foreach ($settings->targets as $target) {
            try {
                $outcome = $target->scan($trivy, $programs, $kernel, $tracker);
            } catch (ScanIncomplete $exception) {
                $outcome = new Outcome($target->name, failures: [$exception], incomplete: ['scan failed']);
            }

            foreach ($outcome->failures as $failure) {
                $this->failWith($failure, $exceptions);
            }

            foreach ($outcome->warnings as $warning) {
                $this->warn("{$outcome->name}: {$warning}.");
            }

            $outcomes[] = $outcome;
        }

        $report = new Report($outcomes);
        $this->line($report->console());

        try {
            (new Telegram($http, $settings->token, $settings->chatId, $settings->topicId))->send($report->html());
        } catch (MessageNotSent $exception) {
            return $this->failWith($exception, $exceptions);
        }

        return $report->complete ? self::SUCCESS : self::FAILURE;
    }

    /**
     * Servers that share a cache store must not block each other: each one scans its own host.
     */
    public function isolatableId(): string
    {
        return (string) gethostname();
    }

    /**
     * Long enough for the slowest possible run: two scans per target, every lookup for its kernel and
     * programs, and the message.
     */
    public function isolationLockExpiresAt(): DateInterval
    {
        try {
            $settings = Settings::read($this->laravel->make(Repository::class));
            $programs = array_sum(array_map(static fn (Target $target): int => count($target->programs), $settings->targets));
            $scans = count($settings->targets) * 2 + $programs * Programs::SCANS;
            $seconds = $scans * ($settings->timeout + Trivy::GRACE_SECONDS) + $programs * Programs::LONGEST_LOOKUP_SECONDS
                + count($settings->targets) * Tracker::LONGEST_SECONDS + 120;
        } catch (InvalidConfiguration) {
            $seconds = 60;
        }

        return new DateInterval("PT{$seconds}S");
    }

    /**
     * Reporting writes to the log, which throws on a full disk. The message must still go out then.
     */
    private function failWith(RuntimeException $exception, ExceptionHandler $exceptions): int
    {
        $this->error($exception->getMessage());

        try {
            $exceptions->report($exception);
        } catch (Throwable) {
            $this->error('This error could not be reported to the exception handler.');
        }

        return self::FAILURE;
    }
}
