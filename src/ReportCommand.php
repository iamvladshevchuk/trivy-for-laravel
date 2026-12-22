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

        $trivy = new Trivy($process, $settings->binary, $settings->cacheDirectory, $settings->timeout);
        $outcomes = [];

        foreach ($settings->targets as $target) {
            try {
                $outcomes[] = $target->scan($trivy);
            } catch (ScanIncomplete $exception) {
                $this->failWith($exception, $exceptions);
                $outcomes[] = Outcome::incomplete($target->name);
            }
        }

        $report = new Report($settings->name, $outcomes);
        $this->line($report->message());

        /** @var Http $http */
        $http = $this->laravel->make(self::HTTP);

        try {
            (new Telegram($http, $settings->token, $settings->chatId, $settings->topicId))->send($report->message());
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
     * Long enough for the slowest possible run: two scans per target and the message.
     */
    public function isolationLockExpiresAt(): DateInterval
    {
        try {
            $settings = Settings::read($this->laravel->make(Repository::class));
            $seconds = count($settings->targets) * 2 * ($settings->timeout + Trivy::GRACE_SECONDS) + 120;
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
