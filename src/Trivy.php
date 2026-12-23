<?php

declare(strict_types=1);

namespace TrivyForLaravel;

use Illuminate\Contracts\Process\ProcessResult;
use Illuminate\Process\Exceptions\ProcessTimedOutException;
use Illuminate\Process\Factory;
use RuntimeException;
use Throwable;
use TrivyForLaravel\Exceptions\ScanIncomplete;
use TrivyForLaravel\Programs\Program;

final readonly class Trivy
{
    public const int GRACE_SECONDS = 60;

    /**
     * Trivy's own JSON lists every file of every package, which is tens of megabytes for a host. This keeps the package
     * counts, the versions of a few programs and kernels, and the findings.
     */
    public const string TEMPLATE = <<<'TEMPLATE'
        [{{ range $i, $result := . }}{{ if $i }},{{ end }}{
            "class": {{ toJson $result.Class }},
            "type": {{ toJson $result.Type }},
            "target": {{ toJson $result.Target }},
            "packages": {{ len $result.Packages }},
            "programs": [null{{ range $result.Packages }}{{ if or (eq .Name "mysql-community-server-minimal") (eq .Name "mysql-community-server") (eq .Name "google-chrome-stable") (hasPrefix "linux-image-" .Name) (hasPrefix "linux" .SrcName) }}, {"package": {{ toJson .Name }}, "source": {{ toJson .SrcName }}, "epoch": {{ toJson .Epoch }}, "version": {{ toJson .Version }}, "release": {{ toJson .Release }}}{{ end }}{{ end }}],
            "vulnerabilities": [{{ range $j, $found := $result.Vulnerabilities }}{{ if $j }},{{ end }}
                {"id": {{ toJson $found.VulnerabilityID }}, "package": {{ toJson $found.PkgName }}, "version": {{ toJson $found.InstalledVersion }}, "fixed": {{ if $found.FixedVersion }}true{{ else }}false{{ end }}}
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
     * @param  list<string>  $options
     *
     * @throws ScanIncomplete
     */
    public function scan(string $subject, string $command, array $options, string $artifact, bool $needsOsPackages = true): Scan
    {
        $results = $this->rows($this->run($subject, $command, [
            '--format=template', '--template='.self::TEMPLATE, '--list-all-pkgs',
        ], $options, $artifact));

        if (! $this->listsPackages($results, $needsOsPackages)) {
            throw ScanIncomplete::because($subject, $needsOsPackages ? 'no operating system packages were found' : 'no packages were found');
        }

        return new Scan($this->findings($results), $this->packages($results), $this->system($results), $this->kernelPackages($results));
    }

    /**
     * @return list<Finding>
     *
     * @throws ScanIncomplete
     */
    public function known(string $subject, Program $program, string $version): array
    {
        try {
            $file = tmpfile() ?: throw new RuntimeException;
            fwrite($file, $this->sbom($program, array_unique([$version, $program->vulnerableVersion()])));
            $path = stream_get_meta_data($file)['uri'] ?? throw new RuntimeException;
        } catch (Throwable) {
            throw ScanIncomplete::because($subject, 'the temporary file for Trivy could not be written');
        }

        $findings = $this->scan($subject, 'sbom', [], $path, false)->findings;

        if (! in_array($program->vulnerableVersion(), array_column($findings, 'version'), true)) {
            throw ScanIncomplete::because($subject, "Trivy does not know {$program->label()}");
        }

        return array_values(array_filter($findings, static fn (Finding $finding): bool => $finding->version === $version));
    }

    /**
     * @throws ScanIncomplete
     */
    public function imageVariable(string $subject, string $image, string $name): string
    {
        $answer = $this->run($subject, 'image', ['--format=json', '--list-all-pkgs=false'], ['--pkg-types=library', '--image-src=remote'], $image);
        $variables = data_get($answer, 'Metadata.ImageConfig.config.Env');

        foreach (is_array($variables) ? $variables : [] as $variable) {
            if (is_string($variable) && str_starts_with($variable, "{$name}=")) {
                return substr($variable, strlen($name) + 1);
            }
        }

        return '';
    }

    /**
     * @param  array<string>  $versions
     */
    private function sbom(Program $program, array $versions): string
    {
        return json_encode([
            'bomFormat' => 'CycloneDX',
            'specVersion' => '1.6',
            'version' => 1,
            'components' => array_map(static fn (string $version): array => [
                'bom-ref' => $version,
                'type' => 'application',
                'name' => $program->value,
                'version' => $version,
                'purl' => "pkg:bitnami/{$program->value}@{$version}",
            ], array_values($versions)),
        ], JSON_THROW_ON_ERROR);
    }

    /**
     * Trivy also reads trivy.yaml and .trivyignore from the working directory, where they could hide findings, so both
     * are pointed at an empty file.
     *
     * @param  list<string>  $format
     * @param  list<string>  $options
     * @return array<array-key, mixed>
     */
    private function run(string $subject, string $command, array $format, array $options, string $artifact): array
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
                    ...$format,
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

        $answer = json_decode($result->output(), true);

        return is_array($answer) ? $answer : throw ScanIncomplete::because($subject, 'Trivy gave invalid JSON');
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
                    $this->text($vulnerability['version'] ?? null),
                );
            }
        }

        return $findings;
    }

    /**
     * @param  list<array<array-key, mixed>>  $results
     * @return array<string, string>
     */
    private function packages(array $results): array
    {
        $packages = [];

        foreach ($results as $result) {
            foreach ($this->rows($result['programs'] ?? null) as $program) {
                $packages[$this->text($program['package'] ?? null)] = $this->text($program['version'] ?? null);
            }
        }

        return $packages;
    }

    /**
     * @param  list<array<array-key, mixed>>  $results
     */
    private function system(array $results): string
    {
        foreach ($results as $result) {
            if (($result['class'] ?? null) === 'os-pkgs') {
                return preg_match('/ \(([^()]+)\)$/D', $this->text($result['target'] ?? null), $matches) === 1 ? $matches[1] : '';
            }
        }

        return '';
    }

    /**
     * @param  list<array<array-key, mixed>>  $results
     * @return array<string, KernelPackage>
     */
    private function kernelPackages(array $results): array
    {
        $packages = [];

        foreach ($results as $result) {
            foreach (($result['class'] ?? null) === 'os-pkgs' ? $this->rows($result['programs'] ?? null) : [] as $package) {
                $source = $this->text($package['source'] ?? null);

                if (str_starts_with($source, 'linux')) {
                    $packages[$this->text($package['package'] ?? null)] = new KernelPackage($source, $this->fullVersion($package));
                }
            }
        }

        return $packages;
    }

    /**
     * @param  array<array-key, mixed>  $package
     */
    private function fullVersion(array $package): string
    {
        $epoch = $package['epoch'] ?? null;
        $release = $this->text($package['release'] ?? null);

        return (is_int($epoch) && $epoch > 0 ? "{$epoch}:" : '').$this->text($package['version'] ?? null).($release === '' ? '' : "-{$release}");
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
