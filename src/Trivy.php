<?php

declare(strict_types=1);

namespace TrivyForLaravel;

use Illuminate\Contracts\Process\ProcessResult;
use Illuminate\Process\Exceptions\ProcessTimedOutException;
use Illuminate\Process\Factory;
use Throwable;
use TrivyForLaravel\Exceptions\ScanIncomplete;

final readonly class Trivy
{
    public const int GRACE_SECONDS = 60;

    /**
     * Trivy's own JSON lists every file of every package, which is tens of megabytes for a host. This keeps the package
     * counts and the findings.
     */
    public const string TEMPLATE = <<<'TEMPLATE'
        [{{ range $i, $result := . }}{{ if $i }},{{ end }}{
            "class": {{ toJson $result.Class }},
            "type": {{ toJson $result.Type }},
            "packages": {{ len $result.Packages }},
            "vulnerabilities": [{{ range $j, $found := $result.Vulnerabilities }}{{ if $j }},{{ end }}
                {"id": {{ toJson $found.VulnerabilityID }}, "package": {{ toJson $found.PkgName }}, "fixed": {{ if $found.FixedVersion }}true{{ else }}false{{ end }}}
            {{- end }}]
        }{{ end }}]
        TEMPLATE;

    private const int END_OF_LIFE = 3;

    /**
     * Only these fixed words of Trivy's error output are repeated, because the rest can hold a proxy password.
     */
    private const array KNOWN_ERRORS = [
        'permission denied', 'no space left on device', 'in use by another process', 'failed to download vulnerability DB',
        'MANIFEST_UNKNOWN', 'UNAUTHORIZED', 'TOOMANYREQUESTS', 'no such host', 'connection refused', 'i/o timeout',
        'context deadline exceeded',
    ];

    private const array PASSED_VARIABLES = [
        'PATH', 'HOME', 'TMPDIR',
        'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY',
        'http_proxy', 'https_proxy', 'no_proxy',
    ];

    public function __construct(
        private Factory $process,
        private string $binary,
        private string $cacheDirectory,
        private int $timeout,
    ) {}

    /**
     * Trivy also reads trivy.yaml and .trivyignore from the working directory, where they could hide findings, so both
     * are pointed at an empty file.
     *
     * @param  list<string>  $options
     * @return list<Finding>
     *
     * @throws ScanIncomplete
     */
    public function scan(string $subject, string $command, array $options, string $artifact, bool $needsOsPackages = true): array
    {
        try {
            $result = $this->process
                ->timeout($this->timeout + self::GRACE_SECONDS)
                ->env($this->environment())
                ->run([
                    $this->binary, $command,
                    '--config=/dev/null',
                    '--ignorefile=/dev/null',
                    '--scanners=vuln',
                    '--severity=HIGH,CRITICAL',
                    '--format=template',
                    '--template='.self::TEMPLATE,
                    '--list-all-pkgs',
                    '--exit-on-eol='.self::END_OF_LIFE,
                    "--cache-dir={$this->cacheDirectory}",
                    "--timeout={$this->timeout}s",
                    '--quiet',
                    '--disable-telemetry',
                    '--skip-version-check',
                    ...$options,
                    $artifact,
                ]);
        } catch (ProcessTimedOutException) {
            throw ScanIncomplete::because($subject, 'Trivy timed out');
        } catch (Throwable) {
            throw ScanIncomplete::because($subject, 'Trivy could not be run');
        }

        if ($result->exitCode() === self::END_OF_LIFE) {
            throw ScanIncomplete::because($subject, 'the operating system is past its end of life');
        }

        if ($result->failed()) {
            throw ScanIncomplete::because($subject, $this->failure($result));
        }

        $results = json_decode($result->output(), true);

        if (! is_array($results)) {
            throw ScanIncomplete::because($subject, 'Trivy gave invalid JSON');
        }

        $results = $this->rows($results);

        if (! $this->listsPackages($results, $needsOsPackages)) {
            throw ScanIncomplete::because($subject, $needsOsPackages ? 'no operating system packages were found' : 'no packages were found');
        }

        return $this->findings($results);
    }

    private function failure(ProcessResult $result): string
    {
        $known = array_filter(
            self::KNOWN_ERRORS,
            static fn (string $error): bool => str_contains($result->errorOutput(), $error),
        );

        return "Trivy exited with code {$result->exitCode()}".($known === [] ? '' : ' ('.implode(', ', $known).')');
    }

    /**
     * @param  list<array<array-key, mixed>>  $results
     */
    private function listsPackages(array $results, bool $needsOsPackages): bool
    {
        foreach ($results as $result) {
            if (($result['packages'] ?? 0) > 0 && (! $needsOsPackages || ($result['class'] ?? null) === 'os-pkgs')) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param  list<array<array-key, mixed>>  $results
     * @return list<Finding>
     */
    private function findings(array $results): array
    {
        $findings = [];

        foreach ($results as $result) {
            foreach ($this->rows($result['vulnerabilities'] ?? null) as $vulnerability) {
                $findings[] = new Finding(
                    $this->text($vulnerability['id'] ?? null),
                    $this->text($vulnerability['package'] ?? null),
                    $this->text($result['type'] ?? null),
                    ($vulnerability['fixed'] ?? null) === true,
                );
            }
        }

        return $findings;
    }

    /**
     * @return list<array<array-key, mixed>>
     */
    private function rows(mixed $value): array
    {
        return is_array($value) ? array_values(array_filter($value, is_array(...))) : [];
    }

    private function text(mixed $value): string
    {
        return is_string($value) ? $value : '';
    }

    /**
     * A child process inherits every variable that is not set to false.
     *
     * @return array<array-key, false>
     */
    private function environment(): array
    {
        return array_fill_keys(array_diff(array_keys(getenv() + $_ENV), self::PASSED_VARIABLES), false);
    }
}
