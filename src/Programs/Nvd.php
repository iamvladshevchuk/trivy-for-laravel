<?php

declare(strict_types=1);

namespace TrivyForLaravel\Programs;

use Illuminate\Support\Sleep;
use TrivyForLaravel\Exceptions\ScanIncomplete;
use TrivyForLaravel\Finding;

final readonly class Nvd
{
    public const int LONGEST_SECONDS = (self::MOST_PAGES + 1) * (self::PAUSE_SECONDS + Web::LONGEST_SECONDS);

    private const int PAGE_SIZE = 1000;

    private const int MOST_PAGES = 10;

    private const int PAUSE_SECONDS = 6;

    private const array METRICS = ['cvssMetricV31', 'cvssMetricV40', 'cvssMetricV30', 'cvssMetricV2'];

    public function __construct(private Web $web) {}

    /**
     * @return list<Finding>
     *
     * @throws ScanIncomplete
     */
    public function known(string $subject, Program $program, string $version): array
    {
        [$name, $vulnerability] = $program === Program::Mysql
            ? ['oracle:mysql_server', 'CVE-2023-21912']
            : ['google:chrome', 'CVE-2023-6702'];

        if ($this->page($subject, $name, $program->vulnerableVersion(), ['cveId' => $vulnerability])['severe'] === []) {
            throw ScanIncomplete::because($subject, "NVD does not know {$program->label()}");
        }

        $severe = [];
        $read = 0;

        for ($page = 0; $page < self::MOST_PAGES; $page++) {
            $answer = $this->page($subject, $name, $version, ['resultsPerPage' => self::PAGE_SIZE, 'startIndex' => $read]);
            $severe = [...$severe, ...$answer['severe']];
            $read += $answer['read'];

            if ($read >= $answer['total']) {
                return array_map(
                    static fn (string $id): Finding => new Finding($id, $program->value, 'nvd', false),
                    array_values(array_unique($severe)),
                );
            }

            if ($answer['read'] === 0) {
                break;
            }
        }

        throw ScanIncomplete::because($subject, 'NVD did not give all its results');
    }

    /**
     * @param  array<string, string|int>  $query
     * @return array{severe: list<string>, read: int, total: int}
     */
    private function page(string $subject, string $name, string $version, array $query): array
    {
        Sleep::for(self::PAUSE_SECONDS)->seconds();
        $answer = $this->web->json($subject, 'NVD', 'https://services.nvd.nist.gov/rest/json/cves/2.0', [
            'cpeName' => "cpe:2.3:a:{$name}:{$version}:*:*:*:*:*:*:*",
            'isVulnerable' => '',
            'noRejected' => '',
            ...$query,
        ]);
        $total = $answer['totalResults'] ?? null;
        $entries = $answer['vulnerabilities'] ?? null;

        if (! is_int($total) || ! is_array($entries)) {
            throw Web::unexpected($subject, 'NVD');
        }

        $severe = [];

        foreach ($entries as $entry) {
            $id = data_get($entry, 'cve.id');

            if (! is_string($id)) {
                throw Web::unexpected($subject, 'NVD');
            }

            if (data_get($entry, 'cve.vulnStatus') !== 'Rejected' && in_array($this->severity(data_get($entry, 'cve.metrics')), ['HIGH', 'CRITICAL'], true)) {
                $severe[] = $id;
            }
        }

        return ['severe' => $severe, 'read' => count($entries), 'total' => $total];
    }

    private function severity(mixed $metrics): mixed
    {
        $severities = ['Primary' => [], 'Secondary' => []];

        foreach (self::METRICS as $version) {
            $scores = data_get($metrics, $version);

            foreach (is_array($scores) ? $scores : [] as $score) {
                $type = data_get($score, 'type') === 'Primary' ? 'Primary' : 'Secondary';
                $severities[$type][] = data_get($score, 'cvssData.baseSeverity') ?? data_get($score, 'baseSeverity');
            }
        }

        return [...$severities['Primary'], ...$severities['Secondary']][0] ?? null;
    }
}
