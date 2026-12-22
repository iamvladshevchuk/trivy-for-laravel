<?php

declare(strict_types=1);

namespace TrivyForLaravel\Programs;

use TrivyForLaravel\Exceptions\ScanIncomplete;

final readonly class Releases
{
    public const int LONGEST_SECONDS = 2 * Web::LONGEST_SECONDS;

    public function __construct(private Web $web) {}

    /**
     * @throws ScanIncomplete
     */
    public function newerThan(string $subject, Program $program, string $version): Release
    {
        return match ($program) {
            Program::Php => $this->php($subject, $version),
            Program::Redis => $this->redis($subject, $version),
            Program::Mysql => $this->mysql($subject, $version),
            Program::Chrome => $this->chrome($subject, $version),
        };
    }

    private function php(string $subject, string $version): Release
    {
        $url = 'https://www.php.net/releases/index.php';
        $line = $this->line($version);
        $branches = $this->web->json($subject, 'php.net', $url, ['json' => '', 'version' => (int) $version])['supported_versions'] ?? null;
        $releases = $this->web->json($subject, 'php.net', $url, ['json' => '', 'version' => $line, 'max' => 100]);

        if (! is_array($branches) || $branches === []) {
            throw Web::unexpected($subject, 'php.net');
        }

        if (! isset($releases[$version])) {
            throw ScanIncomplete::because($subject, "php.net does not list PHP {$version}");
        }

        $security = [];

        foreach ($releases as $name => $release) {
            $tags = data_get($release, 'tags');

            if (is_array($tags) && in_array('security', $tags, true)) {
                $security[] = (string) $name;
            }
        }

        return new Release($version, $line, in_array($line, $branches, true), $this->newer($security, $version));
    }

    private function redis(string $subject, string $version): Release
    {
        $line = $this->line($version);
        $supported = $this->endOfLife($subject, 'redis', $line)['supported'];
        $releases = $this->web->json($subject, 'GitHub', 'https://api.github.com/repos/redis/redis/releases', ['per_page' => 100]);
        $names = [];
        $security = [];

        foreach ($releases as $release) {
            $name = data_get($release, 'tag_name');
            $notes = data_get($release, 'body');

            if (! is_string($name) || ! Programs::isVersion($name) || $this->line($name) !== $line) {
                continue;
            }

            $names[] = $name;

            if (is_string($notes) && preg_match('/\bSECURITY\b|^#+ *Security fixes/m', $notes) === 1) {
                $security[] = $name;
            }
        }

        if ($supported && $names === []) {
            throw ScanIncomplete::because($subject, "GitHub does not list Redis {$line}");
        }

        return new Release($version, $line, $supported, $this->newer($security, $version));
    }

    private function mysql(string $subject, string $version): Release
    {
        $line = $this->line($version);
        ['supported' => $supported, 'latest' => $latest] = $this->endOfLife($subject, 'mysql', $line);

        return new Release($version, $line, $supported, $this->newer([$latest], $version), true);
    }

    private function chrome(string $subject, string $version): Release
    {
        $url = 'https://versionhistory.googleapis.com/v1/chrome/platforms/linux/channels/stable/versions/all/releases';
        $releases = $this->web->json($subject, 'the Chrome version history', $url, ['filter' => 'endtime=none'])['releases'] ?? null;
        $stable = array_filter(
            is_array($releases) ? array_column($releases, 'version') : [],
            static fn (mixed $name): bool => is_string($name) && Programs::isVersion($name),
        );

        if ($stable === []) {
            throw Web::unexpected($subject, 'the Chrome version history');
        }

        return new Release($version, 'stable', true, $this->newer($stable, $version), true);
    }

    /**
     * @return array{supported: bool, latest: string}
     */
    private function endOfLife(string $subject, string $product, string $line): array
    {
        $answer = $this->web->json($subject, 'endoflife.date', "https://endoflife.date/api/v1/products/{$product}/releases/{$line}");
        $ended = data_get($answer, 'result.isEol');
        $latest = data_get($answer, 'result.latest.name');

        if (! is_bool($ended) || ! is_string($latest) || ! Programs::isVersion($latest)) {
            throw Web::unexpected($subject, 'endoflife.date');
        }

        return ['supported' => ! $ended, 'latest' => $latest];
    }

    private function line(string $version): string
    {
        return implode('.', array_slice(explode('.', $version), 0, 2));
    }

    /**
     * @param  array<string>  $names
     * @return list<string>
     */
    private function newer(array $names, string $version): array
    {
        $newer = array_filter($names, static fn (string $name): bool => version_compare($name, $version, '>'));
        usort($newer, static fn (string $a, string $b): int => version_compare($b, $a));

        return $newer;
    }
}
