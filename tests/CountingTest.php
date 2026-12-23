<?php

declare(strict_types=1);

namespace TrivyForLaravel\Tests;

use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\DataProvider;
use TrivyForLaravel\Kernel;

final class CountingTest extends TestCase
{
    private const string OLD = 'linux-modules-6.8.0-155-generic';

    private const string NEW = 'linux-modules-6.8.0-163-generic';

    private const string SHARED = 'linux-tools-common';

    protected function setUp(): void
    {
        parent::setUp();

        $this->fakeTelegram();
    }

    public function test_the_provider_reads_the_running_kernel(): void
    {
        $this->assertEquals(new Kernel(php_uname('r'), php_uname('v')), $this->app->make(Kernel::class));
    }

    public function test_a_kernel_vulnerability_counts_once(): void
    {
        $this->assertHost('⚠️ 4 waiting', '6.8.0-163-generic', $this->host());
    }

    public function test_an_old_kernel_that_is_not_running_does_not_count(): void
    {
        $this->assertHost('⚠️ 1 waiting', '6.8.0-163-generic', $this->host(fixed: [self::OLD], without: [self::NEW, self::SHARED]), ' (3 only in kernels that are not running)');
    }

    public function test_a_fix_for_an_old_kernel_does_not_make_the_running_one_fixable(): void
    {
        $this->assertHost('⚠️ 4 waiting', '6.8.0-163-generic', $this->host(fixed: [self::OLD]));
    }

    public function test_the_running_kernel_counts_until_the_reboot_into_a_newer_one(): void
    {
        $this->assertHost('❌ 3 fixable, 1 waiting', '6.8.0-155-generic', $this->host(fixed: [self::OLD], without: [self::NEW, self::SHARED]));
    }

    public function test_a_newer_kernel_that_is_not_running_does_not_count(): void
    {
        $this->assertHost('⚠️ 1 waiting', '6.8.0-155-generic', $this->host(without: [self::OLD, self::SHARED]), ' (3 only in kernels that are not running)');
    }

    public function test_a_shared_kernel_package_counts_for_any_kernel(): void
    {
        $this->assertHost('❌ 3 fixable, 1 waiting', '6.8.0-163-generic', $this->host(fixed: [self::SHARED], without: [self::NEW]));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function unknownKernels(): array
    {
        return [
            'another kernel' => ['7.0.0-48-generic'],
            'the same number in another flavour' => ['6.8.0-163-lowlatency'],
            'a longer number' => ['6.8.0-1631-generic'],
            'no release' => [''],
        ];
    }

    #[DataProvider('unknownKernels')]
    public function test_every_kernel_counts_when_the_running_one_is_not_installed(string $running): void
    {
        $this->assertHost('❌ 3 fixable, 1 waiting', $running, $this->host(fixed: [self::OLD]), ', running kernel not recognised');
    }

    /**
     * @return array<string, array{string, string, bool}>
     */
    public static function kernelPackages(): array
    {
        $ubuntu = '6.8.0-163-generic';
        $debian = '6.12.43+deb13-amd64';

        return [
            'running image' => [$ubuntu, 'linux-image-6.8.0-163-generic', true],
            'running unsigned image' => [$ubuntu, 'linux-image-unsigned-6.8.0-163-generic', true],
            'running extra modules' => [$ubuntu, 'linux-modules-extra-6.8.0-163-generic', true],
            'running headers' => [$ubuntu, 'linux-headers-6.8.0-163-generic', true],
            'running headers of every flavour' => [$ubuntu, 'linux-headers-6.8.0-163', true],
            'running tools of every flavour' => [$ubuntu, 'linux-tools-6.8.0-163', true],
            'headers for programs' => [$ubuntu, 'linux-libc-dev', true],
            'image that follows the newest kernel' => [$ubuntu, 'linux-image-virtual', true],
            'driver modules' => [$ubuntu, 'linux-modules-nvidia-535-6.8.0-155-generic', true],
            'other image' => [$ubuntu, 'linux-image-6.8.0-155-generic', false],
            'other unsigned image' => [$ubuntu, 'linux-image-unsigned-6.8.0-155-generic', false],
            'other extra modules' => [$ubuntu, 'linux-modules-extra-6.8.0-155-generic', false],
            'other headers' => [$ubuntu, 'linux-headers-6.8.0-155', false],
            'other tools' => [$ubuntu, 'linux-tools-6.8.0-155-generic', false],
            'other flavour' => [$ubuntu, 'linux-modules-6.8.0-163-lowlatency', false],
            'number that starts the same' => [$ubuntu, 'linux-modules-6.8.0-16-generic', false],
            'running Debian image' => [$debian, 'linux-image-6.12.43+deb13-amd64', true],
            'running Debian headers of every flavour' => [$debian, 'linux-headers-6.12.43+deb13-common', true],
            'other Debian headers' => [$debian, 'linux-headers-6.12.38+deb13-common', false],
            'running Debian realtime headers' => ['6.1.0-37-rt-amd64', 'linux-headers-6.1.0-37-common-rt', true],
        ];
    }

    #[DataProvider('kernelPackages')]
    public function test_only_packages_of_another_kernel_are_ignored(string $running, string $package, bool $counts): void
    {
        $scan = $this->scan([['CVE-2026-100026', $package, false]]);
        $scan[0]['programs'][] = ['package' => "linux-image-{$running}", 'source' => 'linux-signed', 'epoch' => 0, 'version' => '6.8.0', 'release' => '163.163'];

        $this->assertHost($counts ? '⚠️ 1 waiting' : '✅ No high or critical vulnerabilities', $running, $scan, $counts ? '' : '(1 only in kernels that are not running)');
    }

    public function test_a_vulnerability_is_fixable_when_one_of_its_packages_is(): void
    {
        $this->assertHost('❌ 1 fixable', '', $this->scan([
            ['CVE-2026-100026', 'libxml2', false],
            ['CVE-2026-100026', 'libxml2-dev', true],
        ]));
    }

    public function test_a_fix_in_a_compiled_binary_does_not_make_a_system_package_fixable(): void
    {
        $this->assertHost('⚠️ 1 waiting', '', [
            ...$this->scan([['CVE-2026-100026', 'libxml2', false]]),
            ...$this->scan([['CVE-2026-100026', 'stdlib', true]], 'gobinary'),
        ]);
    }

    public function test_a_vulnerability_that_the_candidate_has_in_another_package_waits(): void
    {
        $this->fakeTrivy([
            'redis:pinned' => json_encode($this->scan([['CVE-2026-1', 'libssl3', true], ['CVE-2026-1', 'openssl', true], ['CVE-2026-2', 'openssl', true]])),
            'redis:candidate' => json_encode($this->scan([['CVE-2026-1', 'libssl3t64', true]])),
        ]);

        $this->artisan('trivy:report')->expectsOutput("❌ 1 fixable, 1 waiting\nRedis: 1 fixable, 1 waiting")->assertExitCode(0);
    }

    /**
     * @param  list<array<string, mixed>>  $scan
     */
    private function assertHost(string $line, string $running, array $scan, string $suffix = ''): void
    {
        $this->http->fake(['git.launchpad.net/*' => Http::response('', 404)]);
        $this->app->instance(Kernel::class, new Kernel($running, '#'.Str::between($running, '-', '-').'-Ubuntu SMP'));
        $this->fakeTrivy(['/' => json_encode($scan)]);

        $this->artisan('trivy:report')->expectsOutput("{$line}\nApp: ".(str_starts_with($line, '✅') ? '' : Str::after($line, ' ')).$suffix)->assertExitCode(0);
    }

    /**
     * @param  list<string>  $fixed
     * @param  list<string>  $without
     * @return list<array<string, mixed>>
     */
    private function host(array $fixed = [], array $without = []): array
    {
        $scan = json_decode($this->fixture('host'), true);
        $scan[0]['vulnerabilities'] = array_map(
            static fn (array $found): array => [...$found, 'fixed' => in_array($found['package'], $fixed, true)],
            array_values(array_filter($scan[0]['vulnerabilities'], static fn (array $found): bool => ! in_array($found['package'], $without, true))),
        );

        return $scan;
    }

    /**
     * @param  list<array{string, string, bool}>  $vulnerabilities
     * @return list<array<string, mixed>>
     */
    private function scan(array $vulnerabilities, string $type = 'debian'): array
    {
        return [[
            'class' => $type === 'debian' ? 'os-pkgs' : 'lang-pkgs',
            'type' => $type,
            'packages' => 9,
            'programs' => [null],
            'vulnerabilities' => array_map(static fn (array $found): array => array_combine(['id', 'package', 'fixed'], $found), $vulnerabilities),
        ]];
    }
}
