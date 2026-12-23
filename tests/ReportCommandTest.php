<?php

declare(strict_types=1);

namespace TrivyForLaravel\Tests;

use ErrorException;
use Illuminate\Console\CacheCommandMutex;
use Illuminate\Console\Command;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Http\Client\Factory;
use Illuminate\Process\Exceptions\ProcessTimedOutException;
use Illuminate\Process\PendingProcess;
use Illuminate\Process\ProcessResult;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Sleep;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use Symfony\Component\Process\Exception\ProcessTimedOutException as SymfonyTimeoutException;
use Symfony\Component\Process\Process as SymfonyProcess;
use TrivyForLaravel\Exceptions\InvalidConfiguration;
use TrivyForLaravel\Exceptions\MessageNotSent;
use TrivyForLaravel\Exceptions\ScanIncomplete;
use TrivyForLaravel\Trivy;

final class ReportCommandTest extends TestCase
{
    public function test_a_clean_scan_sends_one_line_and_skips_the_candidate(): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy(['/' => $this->fixture('clean'), 'redis:pinned' => $this->fixture('clean')]);

        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSent('✅ <b>No high or critical vulnerabilities</b>');
        Process::assertRanTimes(static fn (): bool => true, 2);
        Exceptions::assertNothingReported();
    }

    public function test_one_fixable_finding_among_many_waiting_asks_for_action(): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy(['/' => $this->fixture('app-fixable')]);

        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSent("❌ <b>1 fixable, 6 waiting</b>\n\n<blockquote><b>App:</b> 1 fixable, 6 waiting</blockquote>");
    }

    public function test_a_fix_inside_a_compiled_binary_only_waits(): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy(['/' => $this->fixture('app-waiting')]);

        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSent("⚠️ <b>6 waiting</b>\n\n<blockquote><b>App:</b> 6 waiting</blockquote>");
    }

    public function test_an_image_is_compared_with_its_candidate(): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy([
            '/' => $this->fixture('clean'),
            'redis:pinned' => $this->fixture('redis-pinned'),
            'redis:candidate' => $this->fixture('redis-candidate'),
        ]);

        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSent("❌ <b>2 fixable, 3 waiting</b>\n\n<blockquote><b>Redis:</b> 2 fixable, 3 waiting</blockquote>");
    }

    public function test_an_image_whose_candidate_is_no_better_only_waits(): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy([
            'redis:pinned' => $this->fixture('redis-candidate'),
            'redis:candidate' => $this->fixture('redis-pinned'),
        ]);

        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSent("⚠️ <b>3 waiting</b>\n\n<blockquote><b>Redis:</b> 3 waiting</blockquote>");
    }

    public function test_a_vulnerability_waits_while_the_candidate_has_it_in_one_of_two_binaries(): void
    {
        $candidate = json_decode($this->fixture('chrome-candidate'), true);
        array_pop($candidate);
        $this->fakeTelegram();
        $this->fakeTrivy([
            'chrome:pinned' => $this->fixture('chrome-pinned'),
            'chrome:candidate' => json_encode($candidate),
        ]);

        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSent("❌ <b>4 fixable, 5 waiting</b>\n\n<blockquote><b>Chrome:</b> 4 fixable, 5 waiting</blockquote>");
    }

    public function test_a_fixable_finding_outranks_an_incomplete_scan(): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy([
            '/' => '[]',
            'redis:pinned' => $this->fixture('redis-pinned'),
            'redis:candidate' => $this->fixture('redis-candidate'),
        ]);

        $this->artisan('trivy:report')->assertExitCode(1);

        $this->assertSent("❌ <b>2 fixable, 3 waiting</b>\n\n<blockquote><b>App:</b> scan failed\n<b>Redis:</b> 2 fixable, 3 waiting</blockquote>");
    }

    public function test_an_incomplete_scan_outranks_waiting_findings(): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy([
            '/' => $this->fixture('app-waiting'),
            'redis:pinned' => Process::result(exitCode: 1),
        ]);

        $this->artisan('trivy:report')->assertExitCode(1);

        $this->assertSent("❔ <b>scan incomplete, 6 waiting</b>\n\n<blockquote><b>App:</b> 6 waiting\n<b>Redis:</b> scan failed</blockquote>");
    }

    /**
     * @return array<string, array{callable(self): mixed, string}>
     */
    public static function incompleteScans(): array
    {
        return [
            'non-zero exit' => [static fn (): mixed => Process::result('[]', 'raw trivy error', 1), 'Trivy exited with code 1'],
            'known error' => [
                static fn (): mixed => Process::result('', 'proxy http://user:secret@proxy.test: mkdir /cache: permission denied', 1),
                'Trivy exited with code 1 (permission denied)',
            ],
            'time out' => [static fn (): mixed => self::timeOut(...), 'Trivy timed out'],
            'cannot start' => [static fn (): mixed => static fn () => throw new RuntimeException('raw start error'), 'Trivy could not be run'],
            'full disk' => [static fn (): mixed => static fn () => throw new ErrorException('fwrite(): No space left on device'), 'Trivy could not be run'],
            'invalid JSON' => [static fn (): mixed => '[{"class": "os-pk', 'Trivy gave invalid JSON'],
            'no output' => [static fn (): mixed => '', 'Trivy gave invalid JSON'],
            'no operating system' => [static fn (): mixed => '[]', 'no operating system packages were found'],
            'no operating system packages' => [
                static fn (): mixed => '[{"class": "os-pkgs", "type": "debian", "packages": 0, "vulnerabilities": []}]',
                'no operating system packages were found',
            ],
            'only library packages' => [
                static fn (): mixed => '[{"class": "lang-pkgs", "type": "composer", "packages": 9, "vulnerabilities": []}]',
                'no operating system packages were found',
            ],
            'end of life' => [static fn (self $test): mixed => Process::result($test->fixture('clean'), exitCode: 3), 'the operating system is past its end of life'],
        ];
    }

    /**
     * @param  callable(self): mixed  $scan
     */
    #[DataProvider('incompleteScans')]
    public function test_an_incomplete_scan_is_never_clean(callable $scan, string $reason): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy(['/' => $scan($this)]);

        $this->artisan('trivy:report')->assertExitCode(1);

        $this->assertSent("❔ <b>scan incomplete</b>\n\n<blockquote><b>App:</b> scan failed</blockquote>");
        $this->assertReported(ScanIncomplete::class, "The Trivy scan of [App] is incomplete: {$reason}.");
    }

    public function test_a_library_scan_needs_at_least_one_package(): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy(['/' => Process::sequence()
            ->push('[]')
            ->push('[{"class": "lang-pkgs", "type": "composer", "packages": 9, "vulnerabilities": []}]')]);
        config()->set('trivy-for-laravel.targets.0.pkg_types', ['library']);

        $this->artisan('trivy:report')->assertExitCode(1);
        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSent("❔ <b>scan incomplete</b>\n\n<blockquote><b>App:</b> scan failed</blockquote>", '✅ <b>No high or critical vulnerabilities</b>');
        $this->assertReported(ScanIncomplete::class, 'The Trivy scan of [App] is incomplete: no packages were found.');
    }

    public function test_the_message_goes_out_when_the_error_cannot_be_logged(): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy(['/' => Process::result(exitCode: 1)]);
        $this->mock(ExceptionHandler::class)->shouldReceive('report')->andThrow(new ErrorException('No space left on device'));

        $this->artisan('trivy:report')
            ->expectsOutputToContain('Trivy exited with code 1')
            ->expectsOutputToContain('could not be reported')
            ->assertExitCode(1);

        $this->assertSent("❔ <b>scan incomplete</b>\n\n<blockquote><b>App:</b> scan failed</blockquote>");
    }

    public function test_a_failed_candidate_scan_keeps_the_findings_as_waiting(): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy([
            'redis:pinned' => $this->fixture('redis-pinned'),
            'redis:candidate' => Process::result(exitCode: 1),
        ]);

        $this->artisan('trivy:report')->assertExitCode(1);

        $this->assertSent("❔ <b>scan incomplete, 5 waiting</b>\n\n<blockquote><b>Redis:</b> 5 waiting, candidate check incomplete</blockquote>");
        $this->assertReported(ScanIncomplete::class, 'The Trivy scan of [Redis candidate] is incomplete: Trivy exited with code 1.');
    }

    public function test_trivy_gets_an_argument_list_and_a_longer_process_timeout(): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy(['/' => $this->fixture('clean'), 'redis:pinned' => $this->fixture('clean')]);
        config()->set('trivy-for-laravel.targets.0', [
            ...self::APP,
            'pkg_types' => ['os'],
            'skip_dirs' => ['/srv'],
            'skip_files' => ['/usr/local/bin/trivy'],
        ]);

        $this->artisan('trivy:report')->assertExitCode(0);

        $always = [
            '--config=/dev/null', '--ignorefile=/dev/null', '--scanners=vuln', '--severity=HIGH,CRITICAL',
            '--format=template', '--template='.Trivy::TEMPLATE, '--list-all-pkgs', '--exit-on-eol=3',
            '--cache-dir=/var/cache/trivy', '--timeout=900s', '--quiet', '--disable-telemetry', '--skip-version-check',
        ];
        Process::assertRan(static fn (PendingProcess $process): bool => $process->timeout === 960 && $process->command === [
            '/usr/local/bin/trivy', 'rootfs', ...$always,
            '--pkg-types=os', '--skip-dirs=/srv', '--skip-files=/usr/local/bin/trivy', '/',
        ]);
        Process::assertRan(static fn (PendingProcess $process): bool => $process->command === [
            '/usr/local/bin/trivy', 'image', ...$always, '--image-src=remote', 'redis:pinned',
        ]);
    }

    public function test_the_real_child_process_gets_no_app_secret(): void
    {
        $directory = sys_get_temp_dir().'/trivy-for-laravel-'.bin2hex(random_bytes(4));
        mkdir($directory);
        $this->setVariable('TMPDIR', $directory);
        $this->setVariable('HTTPS_PROXY', 'http://proxy.test:3128');
        $this->setVariable('DB_PASSWORD', 'app-secret');
        putenv('ONLY_IN_PUTENV=app-secret');
        $_ENV['ONLY_IN_ENV'] = 'app-secret';
        Process::preventStrayProcesses(false);
        config()->set('trivy-for-laravel.binary', __DIR__.'/fixtures/trivy');
        $this->fakeTelegram();

        try {
            $this->artisan('trivy:report')->assertExitCode(0);
            $environment = (string) file_get_contents("{$directory}/environment");
        } finally {
            @unlink("{$directory}/environment");
            rmdir($directory);
            $this->setVariable('TMPDIR', null);
            $this->setVariable('HTTPS_PROXY', null);
            $this->setVariable('DB_PASSWORD', null);
            putenv('ONLY_IN_PUTENV');
            unset($_ENV['ONLY_IN_ENV']);
        }

        $this->assertStringContainsString('HTTPS_PROXY=http://proxy.test:3128', $environment);
        $this->assertStringContainsString('PATH=', $environment);
        $this->assertStringNotContainsString('app-secret', $environment);
        $this->assertStringNotContainsString('APP_KEY', $environment);
    }

    public function test_a_target_name_cannot_break_the_markup(): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy(['/' => $this->fixture('app-waiting')]);
        config()->set('trivy-for-laravel.targets.0.name', "</b>R&D's \"<app>\" \xff");

        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSent("⚠️ <b>6 waiting</b>\n\n<blockquote><b>&lt;/b&gt;R&amp;D&#039;s &quot;&lt;app&gt;&quot; \u{FFFD}:</b> 6 waiting</blockquote>");
    }

    public function test_a_report_name_left_in_a_published_config_is_ignored(): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy(['/' => $this->fixture('clean')]);
        config()->set('trivy-for-laravel.name', 'Shop security');

        $this->artisan('trivy:report')->expectsOutput('✅ No high or critical vulnerabilities')->assertExitCode(0);

        $this->assertSent('✅ <b>No high or critical vulnerabilities</b>');
    }

    public function test_the_topic_is_sent_only_when_it_is_set(): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy(['/' => $this->fixture('clean')]);

        $this->artisan('trivy:report')->assertExitCode(0);
        config()->set('trivy-for-laravel.telegram.topic_id', '42');
        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSame([
            ['chat_id' => '-100200300', 'text' => '✅ <b>No high or critical vulnerabilities</b>', 'parse_mode' => 'HTML'],
            ['chat_id' => '-100200300', 'message_thread_id' => 42, 'text' => '✅ <b>No high or critical vulnerabilities</b>', 'parse_mode' => 'HTML'],
        ], $this->sentMessages());
    }

    public function test_the_request_with_the_token_fires_no_event(): void
    {
        $events = [];
        Event::listen('Illuminate\Http\Client\Events\*', static function (string $event) use (&$events): void {
            $events[] = $event;
        });
        $this->app->make(Factory::class)->fake(['*' => Factory::response(['ok' => true])]);
        $this->fakeTelegram();
        $this->fakeTrivy(['/' => $this->fixture('clean')]);

        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSame([], $events);
        $this->assertSent('✅ <b>No high or critical vulnerabilities</b>');
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function longNames(): array
    {
        return [
            'special characters' => ['Target <&"\'>', 150],
            'emoji' => [str_repeat('🐘', 40), 60],
            'one name that is too long' => [str_repeat('x', 5000), 1],
        ];
    }

    #[DataProvider('longNames')]
    public function test_a_long_message_leaves_out_whole_targets_and_still_counts_them(string $name, int $targets): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy(['/' => $this->fixture('app-waiting')]);
        config()->set('trivy-for-laravel.targets', array_map(static fn (int $number): array => ['type' => 'rootfs', 'name' => "{$name} {$number}", 'path' => '/'], range(1, $targets)));

        $this->artisan('trivy:report')->assertExitCode(0);

        $text = $this->sentMessages()[0]['text'];
        $this->assertLessThanOrEqual(4096, strlen(mb_convert_encoding($text, 'UTF-16LE')) / 2);
        $this->assertSame(1, preg_match('~^⚠️ <b>(\d+) waiting</b>\n\n<blockquote>((?:<b>[^<>]+:</b> \d+ waiting\n)*)… and (\d+) more</blockquote>$~Du', $text, $parts));
        $shown = substr_count($parts[2], "\n");
        $this->assertSame($targets, $shown + (int) $parts[3]);
        $this->assertSame(0, (int) $parts[1] % $targets);
        $this->assertGreaterThan($targets === 1 ? -1 : 20, $shown);
        $this->assertStringNotContainsString('&amp;amp;', $text);
    }

    public function test_a_message_that_fits_names_every_target(): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy(['/' => $this->fixture('app-waiting')]);
        config()->set('trivy-for-laravel.targets', array_map(static fn (int $number): array => ['type' => 'rootfs', 'name' => "Target {$number}", 'path' => '/'], range(1, 50)));

        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSame(50, substr_count($this->sentMessages()[0]['text'], '<b>Target '));
        $this->assertStringNotContainsString('more', $this->sentMessages()[0]['text']);
    }

    public function test_a_refused_message_fails_without_the_token(): void
    {
        $this->http->fake(['*' => Http::response(['ok' => false, 'description' => 'Unauthorized: '.self::TOKEN], 401)]);
        $this->fakeTrivy(['/' => $this->fixture('clean')]);

        $this->assertFailsWithoutTheToken('The Trivy report was not sent: Telegram answered 401 (Unauthorized: [token]).');
    }

    public function test_a_message_that_telegram_cannot_parse_is_not_silent(): void
    {
        $description = "Bad Request: can't parse entities: Can't find end tag corresponding to start tag \"b\"";
        $this->http->fake(['*' => Http::response(['ok' => false, 'error_code' => 400, 'description' => $description], 400)]);
        $this->fakeTrivy(['/' => $this->fixture('clean')]);

        $this->assertFailsWithoutTheToken("The Trivy report was not sent: Telegram answered 400 ({$description}).");
    }

    public function test_an_unreachable_telegram_fails_without_the_token(): void
    {
        $this->http->fake(['*' => Http::failedConnection('cURL error 6 for https://api.telegram.org/bot'.self::TOKEN.'/sendMessage')]);
        $this->fakeTrivy(['/' => $this->fixture('clean')]);

        $this->assertFailsWithoutTheToken('The Trivy report was not sent: Telegram could not be reached.');
    }

    public function test_any_other_http_client_error_fails_without_the_token(): void
    {
        $this->http->fake(static fn () => throw new RuntimeException('Broken middleware for bot'.self::TOKEN));
        $this->fakeTrivy(['/' => $this->fixture('clean')]);

        $this->assertFailsWithoutTheToken('The Trivy report was not sent: Telegram could not be reached.');
    }

    public function test_a_rate_limited_message_is_sent_once_more(): void
    {
        $this->http->fakeSequence()
            ->push(['ok' => false, 'parameters' => ['retry_after' => 7]], 429)
            ->push(['ok' => true]);
        $this->fakeTrivy(['/' => $this->fixture('clean')]);

        $this->artisan('trivy:report')->assertExitCode(0);

        Sleep::assertSequence([Sleep::for(7)->seconds()]);
        $this->http->assertSentCount(2);
    }

    public function test_a_long_rate_limit_waits_a_capped_time_and_then_fails(): void
    {
        $this->http->fake(['*' => Http::response(['ok' => false, 'description' => 'Too Many Requests', 'parameters' => ['retry_after' => 3600]], 429)]);
        $this->fakeTrivy(['/' => $this->fixture('clean')]);

        $this->artisan('trivy:report')->assertExitCode(1);

        Sleep::assertSequence([Sleep::for(60)->seconds()]);
        $this->http->assertSentCount(2);
        $this->assertReported(MessageNotSent::class, 'The Trivy report was not sent: Telegram answered 429 (Too Many Requests).');
    }

    /**
     * @return array<string, array{string, mixed, string}>
     */
    public static function wrongSettings(): array
    {
        return [
            'no token' => ['telegram.token', null, 'telegram.token'],
            'malformed token' => ['telegram.token', 'secret-bot-token', 'telegram.token'],
            'no chat' => ['telegram.chat_id', null, 'telegram.chat_id'],
            'wrong topic' => ['telegram.topic_id', 'general', 'telegram.topic_id'],
            'no telegram' => ['telegram', self::TOKEN, 'telegram'],
            'wrong timeout' => ['timeout', '15m', 'timeout'],
            'no targets' => ['targets', [], 'targets'],
            'target without a type' => ['targets.1', ['name' => 'Redis'], 'targets.1.type'],
            'unknown type' => ['targets.1', ['type' => 'repo', 'name' => 'Code'], 'targets.1.type'],
            'unknown option' => ['targets.1', [...self::APP, 'skip_file' => ['/trivy']], 'targets.1.skip_file'],
            'relative path' => ['targets.1', [...self::APP, 'path' => 'host'], 'targets.1.path'],
            'unknown package type' => ['targets.1', [...self::APP, 'pkg_types' => ['npm']], 'targets.1.pkg_types'],
            'no candidate' => ['targets.1', ['type' => 'image', 'name' => 'Redis', 'image' => 'redis:8'], 'targets.1.candidate'],
            'option as an image' => ['targets.1', [...self::REDIS, 'image' => '--config=/tmp/x'], 'targets.1.image'],
        ];
    }

    #[DataProvider('wrongSettings')]
    public function test_wrong_settings_stop_the_run_before_any_scan(string $key, mixed $value, string $named): void
    {
        Process::fake();
        config()->set("trivy-for-laravel.{$key}", $value);

        $this->assertSame(1, Artisan::call('trivy:report'));

        Process::assertNothingRan();
        $this->http->assertNothingSent();
        $this->assertStringContainsString("[trivy-for-laravel.{$named}]", Artisan::output());
        $this->assertStringNotContainsString('secret-bot-token', Artisan::output());
        Exceptions::assertReported(InvalidConfiguration::class);
    }

    public function test_a_second_run_does_not_start_while_one_is_running(): void
    {
        Process::fake();
        $mutex = app(CacheCommandMutex::class);
        $command = app(Kernel::class)->all()['trivy:report'];
        $this->assertTrue($mutex->create($command));

        $this->artisan('trivy:report')->expectsOutputToContain('already running')->assertExitCode(1);

        Process::assertNothingRan();
        $this->http->assertNothingSent();
    }

    public function test_a_run_on_another_server_does_not_block_this_one(): void
    {
        $this->fakeTelegram();
        $this->fakeTrivy(['/' => $this->fixture('clean')]);
        $sharedByAllServers = new class extends Command
        {
            protected $name = 'trivy:report';
        };
        $this->assertTrue(app(CacheCommandMutex::class)->create($sharedByAllServers));

        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSent('✅ <b>No high or critical vulnerabilities</b>');
        $this->assertSame(gethostname(), app(Kernel::class)->all()['trivy:report']->isolatableId());
    }

    private function assertFailsWithoutTheToken(string $message): void
    {
        $this->assertSame(1, Artisan::call('trivy:report'));

        $this->assertStringContainsString($message, Artisan::output());
        $this->assertStringNotContainsString(self::TOKEN, Artisan::output());
        $this->assertReported(MessageNotSent::class, $message);
        $reported = Exceptions::reported()[0];
        $arguments = array_filter(array_merge(...array_column($reported->getTrace(), 'args')), is_string(...));
        $this->assertNull($reported->getPrevious());
        $this->assertStringNotContainsString(self::TOKEN, $reported->getTraceAsString().implode("\n", $arguments));
    }

    /**
     * @param  class-string<RuntimeException>  $class
     */
    private function assertReported(string $class, string $message): void
    {
        Exceptions::assertReportedCount(1);
        $reported = Exceptions::reported()[0];
        $this->assertInstanceOf($class, $reported);
        $this->assertSame($message, $reported->getMessage());
    }

    private static function timeOut(): never
    {
        $process = new SymfonyProcess(['trivy']);

        throw new ProcessTimedOutException(
            new SymfonyTimeoutException($process, SymfonyTimeoutException::TYPE_GENERAL),
            new ProcessResult($process),
        );
    }

    private function setVariable(string $name, ?string $value): void
    {
        if ($value === null) {
            putenv($name);
            unset($_ENV[$name], $_SERVER[$name]);

            return;
        }

        putenv("{$name}={$value}");
        $_ENV[$name] = $_SERVER[$name] = $value;
    }
}
