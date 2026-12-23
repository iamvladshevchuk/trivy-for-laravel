<?php

declare(strict_types=1);

namespace TrivyForLaravel\Tests;

use Illuminate\Contracts\Console\Kernel;
use Illuminate\Http\Client\Request;
use Illuminate\Process\PendingProcess;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Sleep;
use PHPUnit\Framework\Attributes\DataProvider;
use Throwable;
use TrivyForLaravel\Exceptions\InvalidConfiguration;
use TrivyForLaravel\Exceptions\ScanIncomplete;

final class ProgramsTest extends TestCase
{
    private const string LINE = PHP_MAJOR_VERSION.'.'.PHP_MINOR_VERSION;

    private const string NEXT_PHP = self::LINE.'.'.(PHP_RELEASE_VERSION + 1);

    private const array CANARIES = [
        'php@8.0.0' => ['CVE-2024-4577' => true],
        'redis@7.0.0' => ['CVE-2025-49844' => true],
    ];

    /**
     * @var array<string, mixed>
     */
    private array $php = [];

    protected function setUp(): void
    {
        parent::setUp();

        $this->fakeTelegram();
    }

    public function test_a_current_php_is_clean(): void
    {
        $this->fakePhp(newest: PHP_VERSION);
        $this->fakeSources();

        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSent('✅ <b>No high or critical vulnerabilities</b>');
        Exceptions::assertNothingReported();
    }

    public function test_a_newer_php_security_release_is_one_fixable_finding(): void
    {
        $this->fakePhp(scan: $this->fixture('app-waiting'));
        $this->fakeSources();

        $this->artisan('trivy:report')->expectsOutput("❌ 1 fixable, 6 waiting\nApp: 1 fixable, 6 waiting (PHP ".self::NEXT_PHP.' is out)')->assertExitCode(0);

        $this->assertSent("❌ <b>1 fixable, 6 waiting</b>\n\n<blockquote><b>App:</b> 1 fixable, 6 waiting</blockquote>");
    }

    public function test_a_newer_php_release_without_security_fixes_is_no_finding(): void
    {
        $this->fakePhp(tags: ['']);
        $this->fakeSources();

        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSent('✅ <b>No high or critical vulnerabilities</b>');
    }

    public function test_an_unsupported_php_branch_is_fixable(): void
    {
        $this->fakePhp(newest: PHP_VERSION, branches: ['99.9']);
        $this->fakeSources();

        $this->artisan('trivy:report')->expectsOutput("❌ 1 fixable\nApp: 1 fixable (PHP ".self::LINE.' is unsupported)')->assertExitCode(0);

        $this->assertSent("❌ <b>1 fixable</b>\n\n<blockquote><b>App:</b> 1 fixable</blockquote>");
    }

    public function test_known_php_vulnerabilities_are_fixable_when_a_fixed_version_exists(): void
    {
        $this->fakePhp(newest: PHP_VERSION, known: ['CVE-2026-115560' => true, 'CVE-2026-127960' => false]);
        $this->fakeSources();

        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSent("❌ <b>1 fixable, 1 waiting</b>\n\n<blockquote><b>App:</b> 1 fixable, 1 waiting</blockquote>");
    }

    public function test_a_vulnerability_of_php_and_a_system_package_counts_once(): void
    {
        $this->fakePhp(scan: $this->systemPackage('CVE-2026-115560'), newest: PHP_VERSION, known: ['CVE-2026-115560' => true, 'CVE-2026-127960' => false]);
        $this->fakeSources();

        $this->artisan('trivy:report')->expectsOutput("❌ 1 fixable, 1 waiting\nApp: 1 fixable, 1 waiting")->assertExitCode(0);
    }

    public function test_php_is_incomplete_when_trivy_finds_nothing_for_an_old_version(): void
    {
        $this->fakePhp(newest: PHP_VERSION, canaries: []);
        $this->fakeSources();

        $this->artisan('trivy:report')->assertExitCode(1);

        $this->assertSent("❔ <b>scan incomplete</b>\n\n<blockquote><b>App:</b> PHP check incomplete</blockquote>");
        $this->assertIncomplete('The Trivy scan of [App] is incomplete: Trivy does not know PHP.');
    }

    public function test_a_php_version_that_php_net_does_not_list_is_incomplete(): void
    {
        $this->fakePhp(newest: '1.2.3', running: '1.2.2');
        $this->fakeSources();

        $this->artisan('trivy:report')->assertExitCode(1);

        $this->assertSent("❔ <b>scan incomplete</b>\n\n<blockquote><b>App:</b> PHP check incomplete</blockquote>");
        $this->assertIncomplete('The Trivy scan of [App] is incomplete: php.net does not list PHP '.PHP_VERSION.'.');
    }

    public function test_a_source_that_is_down_gives_a_question_mark(): void
    {
        $this->fakePhp(scan: $this->fixture('app-waiting'));
        $this->fakeSources(['www.php.net/*' => Http::response('Bad gateway', 502)]);

        $this->artisan('trivy:report')->assertExitCode(1);

        $this->assertSent("❔ <b>scan incomplete, 6 waiting</b>\n\n<blockquote><b>App:</b> 6 waiting, PHP check incomplete</blockquote>");
        $this->assertIncomplete('The Trivy scan of [App] is incomplete: php.net answered 502.');
        Sleep::assertSequence([Sleep::for(30)->seconds()]);
    }

    public function test_a_fixable_finding_outranks_a_source_that_is_down(): void
    {
        $this->fakePhp(known: ['CVE-2026-115560' => true]);
        $this->fakeSources(['www.php.net/*' => Http::failedConnection('cURL error 28 for https://www.php.net')]);

        $this->artisan('trivy:report')->assertExitCode(1);

        $this->assertSent("❌ <b>1 fixable</b>\n\n<blockquote><b>App:</b> 1 fixable, PHP check incomplete</blockquote>");
        $this->assertIncomplete('The Trivy scan of [App] is incomplete: php.net could not be reached.');
    }

    public function test_php_is_checked_when_the_folder_scan_fails(): void
    {
        $this->fakePhp(scan: Process::result(exitCode: 1));
        $this->fakeSources();

        $this->artisan('trivy:report')->expectsOutput("❌ 1 fixable\nApp: 1 fixable (PHP ".self::NEXT_PHP.' is out), scan failed')->assertExitCode(1);

        $this->assertSent("❌ <b>1 fixable</b>\n\n<blockquote><b>App:</b> 1 fixable, scan failed</blockquote>");
    }

    public function test_a_source_is_asked_once_more_after_a_rate_limit(): void
    {
        $this->fakePhp();
        $answers = $this->phpAnswers(self::NEXT_PHP, ['security'], [self::LINE], PHP_VERSION);
        $this->fakeSources(['www.php.net/*' => Http::sequence([
            Http::response('Too many requests', 429),
            $answers['branches'],
            $answers['releases'],
        ])]);

        $this->artisan('trivy:report')->expectsOutput("❌ 1 fixable\nApp: 1 fixable (PHP ".self::NEXT_PHP.' is out)')->assertExitCode(0);

        $this->assertSent("❌ <b>1 fixable</b>\n\n<blockquote><b>App:</b> 1 fixable</blockquote>");
        Sleep::assertSequence([Sleep::for(30)->seconds()]);
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function redisVersions(): array
    {
        return [
            'current' => ['8.10.5', '8.12.2', '✅ No high or critical vulnerabilities'],
            'candidate on a newer line' => ['8.10.2', '8.12.2', "❌ 1 fixable\nRedis: 1 fixable (Redis 8.10.5 is out)"],
            'candidate with one of two security releases' => ['8.10.2', '8.10.4', "❌ 1 fixable\nRedis: 1 fixable (Redis 8.10.5 is out)"],
            'candidate with only a bug fix release' => ['8.10.3', '8.10.4', "⚠️ 1 waiting\nRedis: 1 waiting (Redis 8.10.5 is out)"],
            'candidate on a newer line that is behind too' => ['8.10.2', '8.12.1', "⚠️ 1 waiting\nRedis: 1 waiting (Redis 8.10.5 is out)"],
            'unsupported line' => ['8.6.10', '8.12.1', "❌ 1 fixable\nRedis: 1 fixable (Redis 8.6 is unsupported)"],
            'candidate on the same unsupported line' => ['8.6.10', '8.6.10', "⚠️ 1 waiting\nRedis: 1 waiting (Redis 8.6 is unsupported)"],
        ];
    }

    #[DataProvider('redisVersions')]
    public function test_redis_is_compared_with_its_security_releases(string $current, string $candidate, string $message): void
    {
        $this->fakeRedis($current, $candidate);
        $this->fakeSources();

        $this->artisan('trivy:report')->expectsOutput($message)->assertExitCode(0);
    }

    public function test_known_redis_vulnerabilities_are_fixable_when_the_candidate_has_fewer(): void
    {
        $this->fakeRedis('8.10.5', '8.12.2', [
            'redis@8.10.5' => ['CVE-2026-62356' => true, 'CVE-2026-25243' => true],
            'redis@8.12.2' => ['CVE-2026-25243' => true],
        ]);
        $this->fakeSources();

        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSent("❌ <b>1 fixable, 1 waiting</b>\n\n<blockquote><b>Redis:</b> 1 fixable, 1 waiting</blockquote>");
    }

    /**
     * @return array<string, array{string, array<string, bool>, string, int}>
     */
    public static function redisCandidates(): array
    {
        return [
            'gone from both' => ['8.12.2', [], "❌ 1 fixable\nRedis: 1 fixable", 0],
            'still in Redis' => ['8.12.2', ['CVE-2026-25243' => true], "⚠️ 1 waiting\nRedis: 1 waiting", 0],
            'Redis not checked' => ['', [], "❔ scan incomplete, 1 waiting\nRedis: 1 waiting, Redis check incomplete", 1],
        ];
    }

    /**
     * @param  array<string, bool>  $known
     */
    #[DataProvider('redisCandidates')]
    public function test_a_vulnerability_of_redis_and_a_system_package_counts_once(string $candidate, array $known, string $message, int $exitCode): void
    {
        $this->fakeTrivy(
            ['redis:pinned' => $this->systemPackage('CVE-2026-25243'), 'redis:candidate' => $this->fixture('clean')],
            [...self::CANARIES, 'redis@8.10.5' => ['CVE-2026-25243' => true], 'redis@8.12.2' => $known],
            ['redis:pinned' => '8.10.5', 'redis:candidate' => $candidate],
        );
        config()->set('trivy-for-laravel.targets.0.programs', ['redis']);
        $this->fakeSources();

        $this->artisan('trivy:report')->expectsOutput($message)->assertExitCode($exitCode);
    }

    public function test_a_security_release_without_the_urgency_word_counts(): void
    {
        $this->fakeRedis('8.10.5', '8.10.6');
        $this->fakeSources(['api.github.com/*' => Http::response([
            ['tag_name' => '8.10.6', 'draft' => false, 'prerelease' => false, 'body' => "Redis 8.10.6\r\n\r\n### Security fixes\r\n\r\n- (CVE-2026-1) A fix"],
        ])]);

        $this->artisan('trivy:report')->expectsOutput("❌ 1 fixable\nRedis: 1 fixable (Redis 8.10.6 is out)")->assertExitCode(0);

        $this->assertSent("❌ <b>1 fixable</b>\n\n<blockquote><b>Redis:</b> 1 fixable</blockquote>");
    }

    public function test_an_image_without_a_redis_version_is_incomplete(): void
    {
        $this->fakeRedis('', '8.12.2');
        $this->fakeSources();

        $this->artisan('trivy:report')->assertExitCode(1);

        $this->assertSent("❔ <b>scan incomplete</b>\n\n<blockquote><b>Redis:</b> Redis check incomplete</blockquote>");
        $this->assertIncomplete('The Trivy scan of [Redis] is incomplete: the version of Redis was not found.');
    }

    public function test_an_unknown_redis_line_is_incomplete(): void
    {
        $this->fakeRedis('8.99.0', '8.12.2');
        $this->fakeSources(['endoflife.date/*' => Http::response('<!DOCTYPE html>', 404)]);

        $this->artisan('trivy:report')->assertExitCode(1);

        $this->assertIncomplete('The Trivy scan of [Redis] is incomplete: endoflife.date answered 404.');
    }

    public function test_a_vulnerable_mysql_on_an_unsupported_line_is_fixed_by_its_candidate(): void
    {
        $this->fakeMysql('9.6.0', '9.7.4.1');
        $this->fakeSources();

        $this->artisan('trivy:report')->expectsOutput("❌ 2 fixable\nMySQL: 2 fixable (MySQL 9.6 is unsupported)")->assertExitCode(0);

        $this->assertSent("❌ <b>2 fixable</b>\n\n<blockquote><b>MySQL:</b> 2 fixable</blockquote>");
        Exceptions::assertNothingReported();
    }

    public function test_a_mysql_candidate_that_changes_nothing_only_waits(): void
    {
        $this->fakeMysql('9.6.0', '9.6.0');
        $this->fakeSources();

        $this->artisan('trivy:report')->expectsOutput("⚠️ 2 waiting\nMySQL: 2 waiting (MySQL 9.6 is unsupported)")->assertExitCode(0);

        $this->assertSent("⚠️ <b>2 waiting</b>\n\n<blockquote><b>MySQL:</b> 2 waiting</blockquote>");
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function mysqlVersions(): array
    {
        return [
            'newest release' => ['8.4.13', '9.7.4.1', '✅ No high or critical vulnerabilities'],
            'newer than the listed release' => ['9.7.4.1', '9.7.4.1', '✅ No high or critical vulnerabilities'],
            'candidate is the newest release' => ['8.4.11', '8.4.13', "❌ 1 fixable\nMySQL: 1 fixable (MySQL 8.4.13 is out)"],
            'candidate is one of two releases' => ['8.4.11', '8.4.12', "❌ 1 fixable\nMySQL: 1 fixable (MySQL 8.4.13 is out)"],
            'candidate is the same release' => ['8.4.11', '8.4.11', "⚠️ 1 waiting\nMySQL: 1 waiting (MySQL 8.4.13 is out)"],
            'candidate is a critical patch' => ['9.7.4', '9.7.4.1', "❌ 1 fixable\nMySQL: 1 fixable (MySQL 9.7.4.1 is out)"],
            'candidate is a critical patch with a package suffix' => ['9.7.4-1.el9', '9.7.4.1-1.el9', "❌ 1 fixable\nMySQL: 1 fixable (MySQL 9.7.4.1 is out)"],
            'candidate is newer than the listed release' => ['9.7.2', '9.7.10', "❌ 1 fixable\nMySQL: 1 fixable (MySQL 9.7.10 is out)"],
            'candidate is only a rebuilt package' => ['9.7.4-1.el9', '9.7.4-2.el9', '✅ No high or critical vulnerabilities'],
            'candidate is older' => ['9.7.4.1', '9.7.4', '✅ No high or critical vulnerabilities'],
        ];
    }

    #[DataProvider('mysqlVersions')]
    public function test_mysql_is_compared_with_the_newest_release_of_its_line(string $current, string $candidate, string $message): void
    {
        $this->fakeMysql($current, $candidate);
        $this->fakeSources();

        $this->artisan('trivy:report')->expectsOutput($message)->assertExitCode(0);
    }

    public function test_a_failed_lookup_for_the_candidate_keeps_the_counts_and_waits(): void
    {
        $this->fakeMysql('9.6.0', '9.7.4.1');
        $this->fakeSources(['services.nvd.nist.gov/*' => fn (Request $request) => str_contains((string) $request['cpeName'], ':9.7.4.1:')
            ? Http::response('', 503)
            : $this->nvdAnswer($request)]);

        $this->artisan('trivy:report')->expectsOutput("❌ 1 fixable, 1 waiting\nMySQL: 1 fixable, 1 waiting (MySQL 9.6 is unsupported), MySQL check incomplete")->assertExitCode(1);

        $this->assertSent("❌ <b>1 fixable, 1 waiting</b>\n\n<blockquote><b>MySQL:</b> 1 fixable, 1 waiting, MySQL check incomplete</blockquote>");
        $this->assertIncomplete('The Trivy scan of [MySQL candidate] is incomplete: NVD answered 503.');
    }

    public function test_a_clean_mysql_is_incomplete_when_its_candidate_has_no_mysql_package(): void
    {
        $this->fakeMysql('9.7.4', '');
        $this->fakeSources();

        $this->artisan('trivy:report')->assertExitCode(1);

        $this->assertSent("❔ <b>scan incomplete</b>\n\n<blockquote><b>MySQL:</b> MySQL check incomplete</blockquote>");
        $this->assertIncomplete('The Trivy scan of [MySQL candidate] is incomplete: the version of MySQL was not found.');
    }

    public function test_a_clean_mysql_is_incomplete_when_its_candidate_cannot_be_scanned(): void
    {
        $this->fakeMysql('9.7.4', Process::result(exitCode: 1));
        $this->fakeSources();

        $this->artisan('trivy:report')->assertExitCode(1);

        $this->assertSent("❔ <b>scan incomplete</b>\n\n<blockquote><b>MySQL:</b> candidate check incomplete</blockquote>");
        $this->assertIncomplete('The Trivy scan of [MySQL candidate] is incomplete: Trivy exited with code 1.');
    }

    public function test_a_failed_candidate_scan_keeps_the_notes_and_every_failure(): void
    {
        $this->fakeMysql('9.6.0', Process::result(exitCode: 1));
        $this->fakeSources(['services.nvd.nist.gov/*' => Http::response('', 503)]);

        $this->artisan('trivy:report')->expectsOutput("❔ scan incomplete, 1 waiting\nMySQL: 1 waiting (MySQL 9.6 is unsupported), candidate check incomplete, MySQL check incomplete")->assertExitCode(1);

        $this->assertSent("❔ <b>scan incomplete, 1 waiting</b>\n\n<blockquote><b>MySQL:</b> 1 waiting, candidate check incomplete, MySQL check incomplete</blockquote>");
        $this->assertSame([
            'The Trivy scan of [MySQL candidate] is incomplete: Trivy exited with code 1.',
            'The Trivy scan of [MySQL] is incomplete: NVD answered 503.',
        ], array_map(static fn (Throwable $reported): string => $reported->getMessage(), Exceptions::reported()));
    }

    public function test_an_image_without_a_mysql_package_is_incomplete(): void
    {
        $this->fakeTrivy(['mysql:pinned' => $this->fixture('clean')]);
        config()->set('trivy-for-laravel.targets.0.programs', ['mysql']);
        $this->fakeSources();

        $this->artisan('trivy:report')->assertExitCode(1);

        $this->assertSent("❔ <b>scan incomplete</b>\n\n<blockquote><b>MySQL:</b> MySQL check incomplete</blockquote>");
        $this->assertIncomplete('The Trivy scan of [MySQL] is incomplete: the version of MySQL was not found.');
    }

    public function test_chrome_counts_severe_vulnerabilities_and_a_newer_stable_release(): void
    {
        $this->fakeChrome('153.0.8010.47', '159.0.8154.58');
        $this->fakeSources();

        $this->artisan('trivy:report')->expectsOutput("❌ 4 fixable\nChrome: 4 fixable (Chrome 159.0.8154.112 is out)")->assertExitCode(0);

        $this->assertSent("❌ <b>4 fixable</b>\n\n<blockquote><b>Chrome:</b> 4 fixable</blockquote>");
        Sleep::assertSequence(array_fill(0, 4, Sleep::for(6)->seconds()));
    }

    public function test_the_newest_chrome_is_clean(): void
    {
        $this->fakeChrome('159.0.8154.112', '159.0.8154.112');
        $this->fakeSources();

        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSent('✅ <b>No high or critical vulnerabilities</b>');
    }

    public function test_a_chrome_candidate_with_the_same_version_only_waits(): void
    {
        $this->fakeChrome('153.0.8010.47', '153.0.8010.47');
        $this->fakeSources();

        $this->artisan('trivy:report')->expectsOutput("⚠️ 4 waiting\nChrome: 4 waiting (Chrome 159.0.8154.112 is out)")->assertExitCode(0);

        $this->assertSent("⚠️ <b>4 waiting</b>\n\n<blockquote><b>Chrome:</b> 4 waiting</blockquote>");
    }

    public function test_chrome_is_incomplete_when_nvd_finds_nothing_for_an_old_version(): void
    {
        $this->fakeChrome('159.0.8154.112', '159.0.8154.112');
        $this->fakeSources(['services.nvd.nist.gov/*' => Http::response($this->fixture('sources/nvd-none'))]);

        $this->artisan('trivy:report')->assertExitCode(1);

        $this->assertSent("❔ <b>scan incomplete</b>\n\n<blockquote><b>Chrome:</b> Chrome check incomplete</blockquote>");
        $this->assertIncomplete('The Trivy scan of [Chrome] is incomplete: NVD does not know Chrome.');
    }

    public function test_every_nvd_page_is_read(): void
    {
        $entries = json_decode($this->fixture('sources/nvd-chrome-153.0.8010.47'), true)['vulnerabilities'];
        $this->fakeChrome('159.0.8154.112', '159.0.8154.112');
        $this->fakeSources(['services.nvd.nist.gov/*' => fn (Request $request) => isset($request['cveId']) ? $this->nvdAnswer($request) : Http::response([
            'totalResults' => count($entries),
            'vulnerabilities' => array_slice($entries, (int) $request['startIndex'], 3),
        ])]);

        $this->artisan('trivy:report')->assertExitCode(0);

        $this->assertSent("⚠️ <b>3 waiting</b>\n\n<blockquote><b>Chrome:</b> 3 waiting</blockquote>");
    }

    /**
     * @return array<string, array{string}>
     */
    public static function brokenAnswers(): array
    {
        return ['text' => ['maintenance'], 'empty object' => ['{}'], 'wrong types' => ['{"totalResults": "1", "vulnerabilities": [1], "releases": [7], "result": []}']];
    }

    #[DataProvider('brokenAnswers')]
    public function test_a_broken_answer_never_stops_the_message(string $answer): void
    {
        $this->fakeEveryProgram();
        $this->http->fake(['*' => Http::response($answer)]);

        $this->artisan('trivy:report')->assertExitCode(1);

        $this->assertSent("❔ <b>scan incomplete</b>\n\n<blockquote><b>App:</b> PHP check incomplete\n<b>Redis:</b> Redis check incomplete\n<b>Chrome:</b> Chrome check incomplete\n<b>MySQL:</b> MySQL check incomplete</blockquote>");
        $this->assertSame([
            'The Trivy scan of [App] is incomplete: php.net gave an unexpected answer.',
            'The Trivy scan of [Redis] is incomplete: endoflife.date gave an unexpected answer.',
            'The Trivy scan of [Chrome] is incomplete: NVD gave an unexpected answer.',
            'The Trivy scan of [Chrome] is incomplete: the Chrome version history gave an unexpected answer.',
            'The Trivy scan of [MySQL] is incomplete: NVD gave an unexpected answer.',
            'The Trivy scan of [MySQL] is incomplete: endoflife.date gave an unexpected answer.',
        ], array_map(static fn (Throwable $reported): string => $reported->getMessage(), Exceptions::reported()));
    }

    public function test_only_versions_leave_the_app(): void
    {
        config()->set('app.key', 'base64:app-secret');
        config()->set('app.name', 'Shop');
        $this->fakeEveryProgram();
        $this->fakeSources();

        $this->artisan('trivy:report')->assertExitCode(0);

        $requests = $this->http->recorded(static fn (Request $request): bool => ! str_starts_with($request->url(), 'https://api.telegram.org/'));
        $this->assertCount(18, $requests);

        foreach ($requests as [$request]) {
            $sent = $request->url().json_encode($request->headers()).$request->body();
            $this->assertSame('GET', $request->method());
            $this->assertSame(['trivy-for-laravel'], $request->header('User-Agent'));
            $this->assertSame(['Accept', 'Host', 'User-Agent'], collect($request->headers())->keys()->sort()->values()->all());
            $this->assertStringNotContainsString('secret', $sent);
            $this->assertStringNotContainsString('Shop', $sent);
        }
    }

    public function test_the_sbom_scan_uses_the_same_safe_flags(): void
    {
        $this->fakePhp();
        $this->fakeSources();

        $this->artisan('trivy:report')->assertExitCode(0);

        Process::assertRan(static fn (PendingProcess $process): bool => $process->command[1] === 'sbom'
            && array_diff(['--config=/dev/null', '--ignorefile=/dev/null', '--severity=HIGH,CRITICAL', '--disable-telemetry'], $process->command) === []
            && ! is_file(last($process->command)));
    }

    public function test_the_lock_outlives_every_lookup(): void
    {
        $command = app(Kernel::class)->all()['trivy:report'];
        $plain = $command->isolationLockExpiresAt()->s;
        config()->set('trivy-for-laravel.targets.0.programs', ['php']);

        $this->assertSame(2 * 960 + 130 + 120, $plain);
        $this->assertGreaterThan($plain + 4 * 960, $command->isolationLockExpiresAt()->s);
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function wrongPrograms(): array
    {
        return [
            'unknown program' => [[...self::REDIS, 'programs' => ['redis', 'nginx']]],
            'php on an image' => [[...self::REDIS, 'programs' => ['php']]],
            'redis on a folder' => [[...self::APP, 'programs' => ['redis']]],
            'php on another folder' => [[...self::APP, 'path' => '/host', 'programs' => ['php']]],
            'not a list' => [[...self::APP, 'programs' => 'php']],
            'not a name' => [[...self::APP, 'programs' => [['php']]]],
        ];
    }

    /**
     * @param  array<string, mixed>  $target
     */
    #[DataProvider('wrongPrograms')]
    public function test_wrong_programs_stop_the_run_before_any_scan(array $target): void
    {
        Process::fake();
        config()->set('trivy-for-laravel.targets.1', $target);

        $this->assertSame(1, Artisan::call('trivy:report'));

        Process::assertNothingRan();
        $this->http->assertNothingSent();
        $this->assertStringContainsString('[trivy-for-laravel.targets.1.programs]', Artisan::output());
        Exceptions::assertReported(InvalidConfiguration::class);
    }

    /**
     * @param  array<string, mixed>  $scans
     * @param  array<string, array<string, bool>>  $known  Whether each vulnerability is fixed, by "program@version"
     * @param  array<string, string>  $redis  REDIS_VERSION by image reference
     */
    protected function fakeTrivy(array $scans, array $known = [], array $redis = []): void
    {
        parent::fakeTrivy($scans);

        Process::fake(static function (PendingProcess $process) use ($scans, $known, $redis): mixed {
            $command = (array) $process->command;
            $artifact = last($command);

            if (in_array('--format=json', $command, true)) {
                return json_encode(['Metadata' => ['ImageConfig' => ['config' => ['Env' => ['PATH=/bin', "REDIS_VERSION={$redis[$artifact]}"]]]]]);
            }

            if ($command[1] !== 'sbom') {
                return $scans[$artifact];
            }

            $components = json_decode((string) file_get_contents($artifact), true)['components'];
            $vulnerabilities = [];

            foreach ($components as $component) {
                foreach ($known[substr($component['purl'], strlen('pkg:bitnami/'))] ?? [] as $id => $fixed) {
                    $vulnerabilities[] = ['id' => $id, 'package' => $component['name'], 'version' => $component['version'], 'fixed' => $fixed];
                }
            }

            return json_encode([['class' => 'lang-pkgs', 'type' => 'bitnami', 'packages' => count($components), 'programs' => [null], 'vulnerabilities' => $vulnerabilities]]);
        });
    }

    /**
     * @param  list<string>  $tags
     * @param  list<string>  $branches
     * @param  array<string, bool>  $known
     * @param  array<string, array<string, bool>>  $canaries
     */
    private function fakePhp(
        mixed $scan = null,
        string $newest = self::NEXT_PHP,
        array $tags = ['security'],
        array $branches = [self::LINE],
        array $known = [],
        array $canaries = self::CANARIES,
        string $running = PHP_VERSION,
    ): void {
        $this->fakeTrivy(['/' => $scan ?? $this->fixture('clean')], [...$canaries, 'php@'.PHP_VERSION => $known]);
        config()->set('trivy-for-laravel.targets.0.programs', ['php']);
        $this->php = $this->phpAnswers($newest, $tags, $branches, $running);
    }

    /**
     * @param  list<string>  $tags
     * @param  list<string>  $branches
     * @return array{branches: mixed, releases: mixed}
     */
    private function phpAnswers(string $newest, array $tags, array $branches, string $running): array
    {
        $release = json_decode($this->fixture('sources/php-releases'), true)['8.5.14'];

        return [
            'branches' => Http::response([...json_decode($this->fixture('sources/php-branches'), true), 'supported_versions' => $branches]),
            'releases' => Http::response([$newest => [...$release, 'tags' => $tags], $running => $release]),
        ];
    }

    private function fakeEveryProgram(): void
    {
        $this->fakeTrivy([
            '/' => $this->fixture('clean'),
            'redis:pinned' => $this->fixture('clean'),
            'redis:candidate' => $this->fixture('clean'),
            'mysql:pinned' => $this->image('mysql-community-server-minimal', '9.6.0'),
            'mysql:candidate' => $this->image('mysql-community-server-minimal', '9.7.4.1'),
            'chrome:pinned' => $this->image('google-chrome-stable', '153.0.8010.47'),
            'chrome:candidate' => $this->image('google-chrome-stable', '159.0.8154.58'),
        ], self::CANARIES, ['redis:pinned' => '8.10.2', 'redis:candidate' => '8.12.2']);

        foreach (['php', 'redis', 'chrome', 'mysql'] as $index => $program) {
            config()->set("trivy-for-laravel.targets.{$index}.programs", [$program]);
        }

        $this->php = $this->phpAnswers(self::NEXT_PHP, ['security'], [self::LINE], PHP_VERSION);
    }

    /**
     * @param  array<string, array<string, bool>>  $known
     */
    private function fakeRedis(string $current, string $candidate, array $known = []): void
    {
        $this->fakeTrivy(
            ['redis:pinned' => $this->fixture('clean'), 'redis:candidate' => $this->fixture('clean')],
            [...self::CANARIES, ...$known],
            ['redis:pinned' => $current, 'redis:candidate' => $candidate],
        );
        config()->set('trivy-for-laravel.targets.0.programs', ['redis']);
    }

    private function fakeMysql(string $current, mixed $candidate): void
    {
        $this->fakeTrivy([
            'mysql:pinned' => $this->image('mysql-community-server-minimal', $current),
            'mysql:candidate' => is_string($candidate) ? $this->image('mysql-community-server', $candidate) : $candidate,
        ]);
        config()->set('trivy-for-laravel.targets.0.programs', ['mysql']);
    }

    private function fakeChrome(string $current, string $candidate): void
    {
        $this->fakeTrivy([
            'chrome:pinned' => $this->image('google-chrome-stable', $current),
            'chrome:candidate' => $this->image('google-chrome-stable', $candidate),
        ]);
        config()->set('trivy-for-laravel.targets.0.programs', ['chrome']);
    }

    private function systemPackage(string $vulnerability): string
    {
        $results = json_decode($this->fixture('clean'), true);
        $results[0]['vulnerabilities'] = [['id' => $vulnerability, 'package' => 'libssl3', 'fixed' => false]];

        return (string) json_encode($results);
    }

    private function image(string $package, string $version): string
    {
        $results = json_decode($this->fixture('clean'), true);
        [$version, $release] = [...explode('-', $version, 2), '1'];
        $results[0]['programs'] = [null, ['package' => $package, 'source' => $package, 'epoch' => 0, 'version' => $version, 'release' => $release]];

        return (string) json_encode($results);
    }

    /**
     * @param  array<string, mixed>  $overrides
     */
    private function fakeSources(array $overrides = []): void
    {
        $this->http->fake([
            ...$overrides,
            'www.php.net/*' => $overrides['www.php.net/*'] ?? fn (Request $request) => $this->php[isset($request['max']) ? 'releases' : 'branches'],
            'api.github.com/*' => $overrides['api.github.com/*'] ?? Http::response($this->fixture('sources/redis-releases')),
            'endoflife.date/*' => $overrides['endoflife.date/*'] ?? fn (Request $request) => $this->endOfLife($request),
            'versionhistory.googleapis.com/*' => Http::response($this->fixture('sources/chrome-releases')),
            'services.nvd.nist.gov/*' => $overrides['services.nvd.nist.gov/*'] ?? fn (Request $request) => $this->nvdAnswer($request),
        ]);
    }

    private function endOfLife(Request $request): mixed
    {
        [$product, , $line] = array_slice(explode('/', $request->url()), -3);

        return Http::response($this->fixture("sources/endoflife-{$product}-{$line}"));
    }

    private function nvdAnswer(Request $request): mixed
    {
        [, , , , $product, $version] = explode(':', (string) $request['cpeName']);
        $name = 'sources/nvd-'.($product === 'chrome' ? 'chrome' : 'mysql')."-{$version}";

        return Http::response($this->fixture(is_file(__DIR__."/fixtures/{$name}.json") ? $name : 'sources/nvd-none'));
    }

    private function assertIncomplete(string $message): void
    {
        Exceptions::assertReportedCount(1);
        $this->assertInstanceOf(ScanIncomplete::class, Exceptions::reported()[0]);
        $this->assertSame($message, Exceptions::reported()[0]->getMessage());
    }
}
