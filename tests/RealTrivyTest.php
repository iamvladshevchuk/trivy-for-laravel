<?php

declare(strict_types=1);

namespace TrivyForLaravel\Tests;

use Illuminate\Support\Facades\Process;
use TrivyForLaravel\Trivy;

final class RealTrivyTest extends TestCase
{
    public function test_the_recorded_packages_are_what_trivy_answers(): void
    {
        $binary = getenv('TRIVY_BINARY');

        if ($binary === false) {
            $this->markTestSkipped('TRIVY_BINARY is not set.');
        }

        Process::preventStrayProcesses(false);
        $answer = json_decode(Process::run([
            $binary, 'rootfs', '--config=/dev/null', '--scanners=license', '--pkg-types=os', '--list-all-pkgs', '--offline-scan',
            '--format=template', '--template='.Trivy::TEMPLATE, '--quiet', '--disable-telemetry', '--skip-version-check',
            '--cache-dir='.sys_get_temp_dir().'/trivy-for-laravel-real', __DIR__.'/fixtures/root',
        ])->throw()->output(), true);
        $recorded = json_decode($this->fixture('host'), true);

        $this->assertSame($recorded[0]['programs'], $answer[0]['programs']);
        $this->assertSame($recorded[0]['packages'], $answer[0]['packages']);
        $this->assertStringEndsWith(' (ubuntu 24.04)', $answer[0]['target']);
    }
}
