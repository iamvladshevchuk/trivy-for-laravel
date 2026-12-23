<?php

declare(strict_types=1);

namespace TrivyForLaravel\Tests;

use Illuminate\Http\Client\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;
use PHPUnit\Framework\Attributes\DataProvider;
use TrivyForLaravel\Exceptions\InvalidConfiguration;
use TrivyForLaravel\Kernel;
use TrivyForLaravel\Ubuntu\Version;

final class RuledOutTest extends TestCase
{
    private const string FIXED = 'pending (6.8.0-163.163)';

    private const array QEMU = ['id' => 'CVE-2026-3886', 'package' => 'qemu-guest-agent', 'reason' => 'The guest agent has no virtio-gpu code.'];

    private string $directory;

    protected function setUp(): void
    {
        parent::setUp();

        $this->directory = sys_get_temp_dir().'/trivy-for-laravel-'.bin2hex(random_bytes(4));
        config()->set('trivy-for-laravel.cache_dir', $this->directory);
        $this->runningKernel();
    }

    protected function tearDown(): void
    {
        File::deleteDirectory($this->directory);

        parent::tearDown();
    }

    public function test_a_fix_that_the_running_kernel_has_is_ruled_out(): void
    {
        $this->fakeTracker(['CVE-2026-100026' => self::FIXED, 'CVE-2026-138814' => 'released (6.8.0-90.91)', 'CVE-2026-138816' => 'needed']);

        $this->assertReport("⚠️ 2 waiting (2 ruled out)\nApp: 2 waiting (2 ruled out: 2 already fixed)", $this->host());

        $this->assertSent("⚠️ <b>2 waiting (2 ruled out)</b>\n\n<blockquote><b>App:</b> 2 waiting (2 ruled out)</blockquote>");
        $this->assertSame(['trivy-for-laravel'], $this->lookups()->map(static fn (Request $request): string => $request->header('User-Agent')[0])->unique()->all());
    }

    public function test_nothing_left_still_shows_what_was_ruled_out(): void
    {
        $this->fakeTracker(array_fill_keys(['CVE-2026-100026', 'CVE-2026-138814', 'CVE-2026-138816'], self::FIXED));

        $this->assertReport(
            "✅ No high or critical vulnerabilities (4 ruled out)\nApp: 4 ruled out: 3 already fixed, 1 by exception",
            $this->host(),
            [self::QEMU],
        );

        $this->assertSent("✅ <b>No high or critical vulnerabilities (4 ruled out)</b>\n\n<blockquote><b>App:</b> 4 ruled out</blockquote>");
    }

    public function test_an_incomplete_verdict_still_shows_what_was_ruled_out(): void
    {
        $this->fakeTracker(array_fill_keys(['CVE-2026-100026', 'CVE-2026-138814', 'CVE-2026-138816'], self::FIXED));
        $this->fakeTrivy(['/' => json_encode($this->host()), 'redis:pinned' => Process::result(exitCode: 1)]);
        config()->set('trivy-for-laravel.targets.0.exceptions', [self::QEMU]);

        $this->artisan('trivy:report')->assertExitCode(1);

        $this->assertSent("❔ <b>scan incomplete (4 ruled out)</b>\n\n<blockquote><b>App:</b> 4 ruled out\n<b>Redis:</b> scan failed</blockquote>");
    }

    /**
     * @return array<string, array{string}>
     */
    public static function statusesWithoutProof(): array
    {
        return [
            'needed' => ['needed'],
            'triage' => ['needs-triage'],
            'ignored with a version' => ['ignored (6.8.0-1.1)'],
            'deferred with a version' => ['deferred (6.8.0-1.1)'],
            'not affected' => ['not-affected (6.8.0-1.1)'],
            'absent' => ['DNE'],
            'no version' => ['released'],
            'a date for a version' => ['pending (soon)'],
            'two versions' => ['released (6.8.0-1.1, 6.8.0-2.2)'],
            'a newer version' => ['pending (6.8.0-164.164)'],
            'a newer upload' => ['pending (6.8.0-163.163.1)'],
            'a newer version that sorts first as text' => ['pending (6.8.0-1000.1)'],
            'text after the version' => ['released (6.8.0-1.1) reverted'],
        ];
    }

    #[DataProvider('statusesWithoutProof')]
    public function test_a_status_without_proof_keeps_the_finding(string $status): void
    {
        $this->fakeTracker(['CVE-2026-100026' => $status]);

        $this->assertReport("⚠️ 1 waiting\nApp: 1 waiting", $this->host(['CVE-2026-100026']));
    }

    public function test_the_status_of_another_release_or_source_keeps_the_finding(): void
    {
        $this->fakeTracker(['CVE-2026-100026' => implode("\n", [
            'needed', 'jammy_linux: pending (5.15.0-1.1)', 'noble_linux-aws: released (6.8.0-1.1)', 'esm-infra/noble_linux: released (6.8.0-1.1)',
            ' noble_linux: released (6.8.0-1.1)', 'upstream_linux: released (6.8.0-1.1)',
        ])]);

        $this->assertReport("⚠️ 1 waiting\nApp: 1 waiting", $this->host(['CVE-2026-100026']));
    }

    /**
     * @return array<string, array{callable(): mixed}>
     */
    public static function failedLookups(): array
    {
        return [
            'tracker down' => [static fn (): mixed => Http::failedConnection()],
            'server error' => [static fn (): mixed => Http::response('', 503)],
            'too many requests' => [static fn (): mixed => Http::response('', 429)],
            'redirect' => [static fn (): mixed => Http::response(self::file('CVE-2026-100026', self::FIXED), 302)],
            'empty file' => [static fn (): mixed => Http::response('')],
            'web page' => [static fn (): mixed => Http::response('<html>noble_linux: released (6.8.0-1.1)</html>')],
            'file of another vulnerability' => [static fn (): mixed => Http::response(self::file('CVE-2026-100027', self::FIXED))],
            'two candidates' => [static fn (): mixed => Http::response("Candidate: CVE-2026-1000\n".self::file('CVE-2026-100026', self::FIXED))],
            'two statuses' => [static fn (): mixed => Http::response(self::file('CVE-2026-100026', self::FIXED."\nnoble_linux: needed"))],
            'huge file' => [static fn (): mixed => Http::response(self::file('CVE-2026-100026', self::FIXED).str_repeat(' ', 2_000_000))],
        ];
    }

    /**
     * @param  callable(): mixed  $answer
     */
    #[DataProvider('failedLookups')]
    public function test_a_failed_lookup_keeps_the_finding_and_is_told_in_the_console(callable $answer): void
    {
        $this->fakeTelegram();
        $this->http->fake(['git.launchpad.net/*' => $answer()]);
        $this->fakeTrivy(['/' => json_encode($this->host(['CVE-2026-100026']))]);

        $this->artisan('trivy:report')
            ->expectsOutput('App: 1 of 1 lookups in the Ubuntu CVE tracker failed or were not made, so those vulnerabilities still count.')
            ->expectsOutput("⚠️ 1 waiting\nApp: 1 waiting")
            ->assertExitCode(0);

        $this->assertSent("⚠️ <b>1 waiting</b>\n\n<blockquote><b>App:</b> 1 waiting</blockquote>");
        $this->assertFileDoesNotExist("{$this->directory}/trivy-for-laravel/ubuntu-cve-tracker.json");
        Exceptions::assertNothingReported();
    }

    public function test_a_dead_tracker_is_asked_only_a_few_times(): void
    {
        $this->fakeTelegram();
        $this->http->fake(['git.launchpad.net/*' => Http::failedConnection()]);
        $this->fakeTrivy(['/' => json_encode($this->host($this->many(40)))]);

        $this->artisan('trivy:report')->expectsOutputToContain('40 of 40 lookups')->assertExitCode(0);

        $this->assertLessThanOrEqual(4, $this->lookups()->count());
    }

    public function test_a_slow_tracker_is_left_and_the_next_run_goes_on(): void
    {
        $slow = true;
        $this->fakeTelegram();
        $this->http->fake(['git.launchpad.net/*' => function (Request $request) use (&$slow): mixed {
            $this->travel($slow ? 50 : 0)->seconds();

            return Http::response(self::file(basename($request->url()), self::FIXED));
        }]);
        $this->fakeTrivy(['/' => json_encode($this->host($this->many(12)))]);

        $this->artisan('trivy:report')->expectsOutputToContain('8 of 12 lookups')->expectsOutputToContain('8 waiting (4 ruled out')->assertExitCode(0);
        $slow = false;
        $this->artisan('trivy:report')->expectsOutputToContain('12 ruled out')->assertExitCode(0);

        $this->assertSame(12, $this->lookups()->count());
    }

    public function test_a_vulnerability_that_the_tracker_does_not_list_still_counts(): void
    {
        $this->fakeTelegram();
        $this->http->fake(['git.launchpad.net/*' => Http::response('', 404)]);
        $this->fakeTrivy(['/' => json_encode($this->host(['CVE-2026-100026']))]);

        for ($run = 0; $run < 2; $run++) {
            $this->artisan('trivy:report')
                ->expectsOutput('App: 1 not found in the Ubuntu CVE tracker, so they still count.')
                ->expectsOutput("⚠️ 1 waiting\nApp: 1 waiting")
                ->assertExitCode(0);
        }

        $this->assertSame(1, $this->lookups()->count());
    }

    public function test_answers_are_kept_and_an_open_one_is_asked_again_sooner(): void
    {
        $this->fakeTracker(['CVE-2026-100026' => self::FIXED, 'CVE-2026-138814' => 'needed']);
        $scan = $this->host(['CVE-2026-100026', 'CVE-2026-138814']);
        $lookups = [];

        foreach ([0, 24, 48, 24 * 28] as $hours) {
            $this->travel($hours)->hours();
            $this->assertReport("⚠️ 1 waiting (1 ruled out)\nApp: 1 waiting (1 ruled out: 1 already fixed)", $scan);
            $lookups[] = $this->lookups()->count();
        }

        $this->assertSame([2, 2, 3, 5], $lookups);
    }

    public function test_an_open_answer_is_asked_again_after_a_kernel_update(): void
    {
        $this->fakeTracker(['CVE-2026-100026' => 'needed']);
        $this->assertReport("⚠️ 1 waiting\nApp: 1 waiting", $this->host(['CVE-2026-100026']));

        $this->runningKernel('6.8.0-164-generic', '#164-Ubuntu SMP');
        $this->assertReport("⚠️ 1 waiting\nApp: 1 waiting", json_decode(str_replace('163', '164', (string) json_encode($this->host(['CVE-2026-100026']))), true));

        $this->assertSame(2, $this->lookups()->count());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function brokenCaches(): array
    {
        return [
            'no JSON' => ['{"CVE-2026-100026 noble_linux": {'],
            'no list' => ['7'],
            'wrong row' => ['{"CVE-2026-100026 noble_linux": {"fix": 1, "installed": null}}'],
            'from the future' => ['{"CVE-2026-100026 noble_linux": {"fix": "6.8.0-1.1", "installed": "6.8.0-163.163", "time": 99999999999, "exists": true}}'],
        ];
    }

    #[DataProvider('brokenCaches')]
    public function test_a_broken_cache_is_not_believed(string $content): void
    {
        File::ensureDirectoryExists("{$this->directory}/trivy-for-laravel");
        File::put("{$this->directory}/trivy-for-laravel/ubuntu-cve-tracker.json", $content);
        $this->fakeTracker(['CVE-2026-100026' => 'needed']);

        $this->assertReport("⚠️ 1 waiting\nApp: 1 waiting", $this->host(['CVE-2026-100026']));

        $this->assertSame(1, $this->lookups()->count());
    }

    public function test_a_cache_that_cannot_be_written_is_told_and_changes_nothing_else(): void
    {
        config()->set('trivy-for-laravel.cache_dir', '/dev/null');
        $this->fakeTracker(['CVE-2026-100026' => self::FIXED]);
        $this->fakeTrivy(['/' => json_encode($this->host(['CVE-2026-100026']))]);

        $this->artisan('trivy:report')->expectsOutputToContain('could not be saved')->expectsOutputToContain('1 ruled out')->assertExitCode(0);
    }

    /**
     * @return array<string, array{callable(array<string, mixed>): array<string, mixed>}>
     */
    public static function findingsThatAreNotLookedUp(): array
    {
        $finding = static fn (array $changes): callable => static fn (array $result): array => [
            ...$result, 'vulnerabilities' => array_map(static fn (array $found): array => [...$found, ...$changes], $result['vulnerabilities']),
        ];

        return [
            'another package' => [$finding(['package' => 'qemu-guest-agent'])],
            'an older shared package' => [$finding(['version' => '6.8.0-155.155'])],
            'a newer shared package' => [$finding(['version' => '6.8.0-170.170'])],
            'an ID that is no CVE' => [$finding(['id' => 'CVE-2026-1/../../x'])],
            'an ID with a line break' => [$finding(['id' => "CVE-2026-100026\n"])],
            'another Ubuntu release' => [static fn (array $result): array => [...$result, 'target' => '/ (ubuntu 22.04)']],
            'another distribution' => [static fn (array $result): array => [...$result, 'target' => '/ (debian 13.1)', 'type' => 'debian']],
            'an unknown system' => [static fn (array $result): array => [...$result, 'target' => '/']],
            'no source package' => [static fn (array $result): array => [...$result, 'programs' => array_map(static fn (array $row): array => array_diff_key($row, ['source' => 0]), array_filter($result['programs']))]],
        ];
    }

    /**
     * @param  callable(array<string, mixed>): array<string, mixed>  $change
     */
    #[DataProvider('findingsThatAreNotLookedUp')]
    public function test_only_the_running_kernel_of_ubuntu_is_looked_up(callable $change): void
    {
        $this->fakeTracker([]);

        $this->assertReport("⚠️ 1 waiting\nApp: 1 waiting", [$change($this->host(['CVE-2026-100026'])[0])]);

        $this->assertSame(0, $this->lookups()->count());
    }

    public function test_a_vulnerability_with_a_package_to_update_is_not_looked_up(): void
    {
        $scan = $this->host(['CVE-2026-100026']);
        $scan[0]['vulnerabilities'][1]['fixed'] = true;
        $this->fakeTracker([]);

        $this->assertReport("❌ 1 fixable\nApp: 1 fixable", $scan);

        $this->assertSame(0, $this->lookups()->count());
    }

    public function test_a_vulnerability_that_another_package_has_too_still_counts(): void
    {
        $scan = $this->host(['CVE-2026-100026']);
        $scan[0]['vulnerabilities'][] = ['id' => 'CVE-2026-100026', 'package' => 'bpftool', 'version' => '7.4.0', 'fixed' => false];
        $this->fakeTracker(['CVE-2026-100026' => self::FIXED]);

        $this->assertReport("⚠️ 1 waiting\nApp: 1 waiting", $scan);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function otherKernels(): array
    {
        return [
            'not installed' => ['6.8.0-170-generic', '#170-Ubuntu SMP'],
            'another upload of the same release' => ['6.8.0-163-generic', '#162-Ubuntu SMP'],
            'a custom build' => ['6.8.0-163-generic', '#163 SMP'],
            'no build' => ['6.8.0-163-generic', ''],
        ];
    }

    #[DataProvider('otherKernels')]
    public function test_an_unproven_running_kernel_is_not_looked_up(string $release, string $build): void
    {
        $this->runningKernel($release, $build);
        $this->fakeTracker([]);

        $this->assertReport("⚠️ 1 waiting\nApp: 1 waiting", $this->host(['CVE-2026-100026']));

        $this->assertSame(0, $this->lookups()->count());
    }

    public function test_a_hardware_enablement_kernel_is_looked_up_under_its_own_source(): void
    {
        $this->runningKernel('7.0.0-56-generic', '#56~24.04.1-Ubuntu SMP PREEMPT_DYNAMIC');
        $scan = str_replace(['6.8.0-163.163', '6.8.0-163', '"linux"'], ['7.0.0-56.56~24.04.1', '7.0.0-56', '"linux-hwe-7.0"'], (string) json_encode($this->host(['CVE-2026-100026'])));
        $this->fakeTracker(['CVE-2026-100026' => "needed\nnoble_linux-hwe-7.0: pending (7.0.0-56.56~24.04.1)"]);

        $this->assertReport("✅ No high or critical vulnerabilities (1 ruled out)\nApp: 1 ruled out: 1 already fixed", json_decode($scan, true));
    }

    public function test_an_exception_needs_the_same_vulnerability_and_package(): void
    {
        $scan = $this->host(['CVE-2026-3886']);

        foreach ([['package' => 'qemu-system-x86'], ['package' => 'qemu-guest'], ['id' => 'CVE-2026-388']] as $change) {
            $this->fakeTracker([]);
            $this->assertReport("⚠️ 1 waiting\nApp: 1 waiting", $scan, [[...self::QEMU, ...$change]]);
        }
    }

    public function test_an_exception_for_one_package_keeps_the_vulnerability_of_another(): void
    {
        $this->fakeTracker([]);
        $scan = $this->host(['CVE-2026-3886']);
        $scan[0]['vulnerabilities'][] = [...$scan[0]['vulnerabilities'][0], 'package' => 'qemu-utils'];

        $this->assertReport("⚠️ 1 waiting\nApp: 1 waiting", $scan, [self::QEMU]);
    }

    public function test_an_exception_works_for_an_image(): void
    {
        $this->fakeTelegram();
        $row = static fn (string $id, string $package): array => ['id' => $id, 'package' => $package, 'fixed' => false];
        $scan = static fn (array ...$rows): string => (string) json_encode([['class' => 'os-pkgs', 'type' => 'alpine', 'packages' => 9, 'vulnerabilities' => $rows]]);
        $this->fakeTrivy([
            'redis:pinned' => $scan($row('CVE-2026-1', 'busybox'), $row('CVE-2026-2', 'openssl')),
            'redis:candidate' => $scan($row('CVE-2026-1', 'busybox'), $row('CVE-2026-2', 'openssl')),
        ]);
        config()->set('trivy-for-laravel.targets.0.exceptions', [['id' => 'CVE-2026-1', 'package' => 'busybox', 'reason' => 'The applet is not built in.']]);

        $this->artisan('trivy:report')->expectsOutput("⚠️ 1 waiting (1 ruled out)\nRedis: 1 waiting (1 ruled out: 1 by exception)")->assertExitCode(0);
    }

    /**
     * @return array<string, array{mixed, string}>
     */
    public static function wrongExceptions(): array
    {
        return [
            'no reason' => [[array_diff_key(self::QEMU, ['reason' => 0])], 'exceptions.0.reason'],
            'blank reason' => [[[...self::QEMU, 'reason' => ' ']], 'exceptions.0.reason'],
            'no package' => [[array_diff_key(self::QEMU, ['package' => 0])], 'exceptions.0.package'],
            'no ID' => [[array_diff_key(self::QEMU, ['id' => 0])], 'exceptions.0.id'],
            'pattern for an ID' => [[[...self::QEMU, 'id' => 'CVE-*']], 'exceptions.0.id'],
            'unknown key' => [[[...self::QEMU, 'until' => '2027']], 'exceptions.0.until'],
            'only an ID' => [['CVE-2026-3886'], 'exceptions.0'],
            'no list' => ['CVE-2026-3886', 'exceptions'],
        ];
    }

    #[DataProvider('wrongExceptions')]
    public function test_a_wrong_exception_stops_the_run(mixed $exceptions, string $named): void
    {
        Process::fake();
        config()->set('trivy-for-laravel.targets.0.exceptions', $exceptions);

        $this->assertSame(1, Artisan::call('trivy:report'));

        $this->assertStringContainsString("[trivy-for-laravel.targets.0.{$named}]", Artisan::output());
        Process::assertNothingRan();
        $this->http->assertNothingSent();
        Exceptions::assertReported(InvalidConfiguration::class);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function versionsInOrder(): array
    {
        return [
            'number' => ['6.8.0-99.99', '6.8.0-163.163'],
            'leading zeros' => ['1.01-1', '1.2-1'],
            'tilde' => ['1.0~rc1-1', '1.0-1'],
            'tilde in the revision' => ['7.0.0-56.56~24.04.1', '7.0.0-56.56'],
            'epoch' => ['9.9-1', '1:0.1-1'],
            'suffix' => ['6.8.0-163.163', '6.8.0-163.163+fips1'],
            'letter before a sign' => ['1.0a-1', '1.0+-1'],
            'no revision' => ['1.0', '1.0-1'],
            'hyphen in the version' => ['1.0-1-9', '1.0-2-1'],
            'longer than an integer' => ['1.99999999999999999998', '1.99999999999999999999'],
        ];
    }

    #[DataProvider('versionsInOrder')]
    public function test_versions_are_compared_like_dpkg_does(string $older, string $newer): void
    {
        $this->assertTrue(Version::read($older)?->isAtMost(Version::read($newer)));
        $this->assertFalse(Version::read($newer)?->isAtMost(Version::read($older)));
        $this->assertTrue(Version::read($older)->isAtMost(Version::read($older)));
    }

    private function runningKernel(string $release = '6.8.0-163-generic', string $build = '#163-Ubuntu SMP PREEMPT_DYNAMIC Tue Dec  1 10:00:00 UTC 2026'): void
    {
        $this->app->instance(Kernel::class, new Kernel($release, $build));
    }

    /**
     * @param  array<string, string>  $statuses
     */
    private function fakeTracker(array $statuses): void
    {
        $this->fakeTelegram();

        foreach ($statuses as $id => $status) {
            $this->http->fake(["https://git.launchpad.net/ubuntu-cve-tracker/plain/active/{$id}" => Http::response(self::file($id, $status))]);
        }
    }

    private static function file(string $id, string $status): string
    {
        return "Candidate: {$id}\nPublicDate: 2026-11-30 14:18:00 UTC\nDescription:\n In the Linux kernel, a bug.\nPriority: high\n\nPatches_linux:\nupstream_linux: released (7.4~rc1, 6.8.y)\njammy_linux: needed\nnoble_linux: {$status}\n";
    }

    /**
     * @return Collection<int, Request>
     */
    private function lookups(): Collection
    {
        return $this->http->recorded(static fn (Request $request): bool => str_starts_with($request->url(), 'https://git.launchpad.net/'))->map(static fn (array $pair): Request => $pair[0])->values();
    }

    /**
     * @param  list<array<string, mixed>>  $scan
     * @param  list<array<string, string>>  $exceptions
     */
    private function assertReport(string $output, array $scan, array $exceptions = []): void
    {
        $this->fakeTrivy(['/' => json_encode($scan)]);
        config()->set('trivy-for-laravel.targets.0.exceptions', $exceptions);

        $this->artisan('trivy:report')->expectsOutput($output)->assertExitCode(0);
    }

    /**
     * @return list<string>
     */
    private function many(int $count): array
    {
        return array_map(static fn (int $number): string => "CVE-2026-{$number}", range(5001, 5000 + $count));
    }

    /**
     * @param  list<string>|null  $only
     * @return list<array<string, mixed>>
     */
    private function host(?array $only = null): array
    {
        $scan = json_decode($this->fixture('host'), true);
        $known = array_column($scan[0]['vulnerabilities'], 'id');
        $scan[0]['vulnerabilities'] = array_values(array_filter($scan[0]['vulnerabilities'], static fn (array $found): bool => $only === null || in_array($found['id'], $only, true)));

        foreach (array_diff($only ?? [], $known) as $id) {
            $scan[0]['vulnerabilities'][] = ['id' => $id, 'package' => 'linux-modules-6.8.0-163-generic', 'version' => '6.8.0-163.163', 'fixed' => false];
        }

        return $scan;
    }
}
