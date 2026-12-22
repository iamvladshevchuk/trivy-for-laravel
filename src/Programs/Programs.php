<?php

declare(strict_types=1);

namespace TrivyForLaravel\Programs;

use Illuminate\Support\Str;
use TrivyForLaravel\Exceptions\ScanIncomplete;
use TrivyForLaravel\Trivy;

final readonly class Programs
{
    public const int SCANS = 4;

    public const int LONGEST_LOOKUP_SECONDS = 2 * (Nvd::LONGEST_SECONDS + Releases::LONGEST_SECONDS);

    public function __construct(private Trivy $trivy, private Nvd $nvd, private Releases $releases) {}

    public static function isVersion(string $text): bool
    {
        return preg_match('/^\d+(\.\d+){2,3}$/D', $text) === 1;
    }

    /**
     * @param  array<string, string>  $packages  Versions by package name
     */
    public function check(string $subject, Program $program, string $image = '', array $packages = []): Check
    {
        $known = null;
        $release = null;
        $failures = [];

        try {
            $version = $this->version($subject, $program, $image, $packages);
        } catch (ScanIncomplete $exception) {
            return new Check($program, null, null, [$exception]);
        }

        try {
            $known = match ($program) {
                Program::Php, Program::Redis => $this->trivy->known($subject, $program, $version),
                Program::Mysql, Program::Chrome => $this->nvd->known($subject, $program, $version),
            };
        } catch (ScanIncomplete $exception) {
            $failures[] = $exception;
        }

        try {
            $release = $this->releases->newerThan($subject, $program, $version);
        } catch (ScanIncomplete $exception) {
            $failures[] = $exception;
        }

        return new Check($program, $known, $release, $failures);
    }

    /**
     * @param  array<string, string>  $packages  Versions by package name in the candidate image
     *
     * @throws ScanIncomplete
     */
    public function withCandidate(string $subject, Check $check, array $packages): Check
    {
        return $check->program === Program::Mysql && $check->release !== null
            ? new Check($check->program, $check->known, $check->release->withCandidate($this->version($subject, $check->program, '', $packages)), $check->failures)
            : $check;
    }

    /**
     * @param  array<string, string>  $packages
     */
    private function version(string $subject, Program $program, string $image, array $packages): string
    {
        $version = match ($program) {
            Program::Php => PHP_VERSION,
            Program::Redis => $this->trivy->imageVariable($subject, $image, 'REDIS_VERSION'),
            Program::Mysql => Str::before($packages['mysql-community-server-minimal'] ?? $packages['mysql-community-server'] ?? '', '-'),
            Program::Chrome => $packages['google-chrome-stable'] ?? '',
        };

        return self::isVersion($version)
            ? $version
            : throw ScanIncomplete::because($subject, "the version of {$program->label()} was not found");
    }
}
