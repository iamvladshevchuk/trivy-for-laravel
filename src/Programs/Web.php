<?php

declare(strict_types=1);

namespace TrivyForLaravel\Programs;

use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Sleep;
use Throwable;
use TrivyForLaravel\Exceptions\ScanIncomplete;

final readonly class Web
{
    public const int LONGEST_SECONDS = 2 * self::TIMEOUT_SECONDS + self::RETRY_SECONDS;

    private const int TIMEOUT_SECONDS = 60;

    private const int RETRY_SECONDS = 30;

    public function __construct(private Factory $http) {}

    /**
     * @param  array<string, string|int>  $query
     * @return array<array-key, mixed>
     *
     * @throws ScanIncomplete
     */
    public function json(string $subject, string $source, string $url, array $query = []): array
    {
        $response = $this->get($subject, $source, $url, $query);

        if ($response->status() === 429 || $response->serverError()) {
            Sleep::for(self::RETRY_SECONDS)->seconds();
            $response = $this->get($subject, $source, $url, $query);
        }

        if (! $response->successful()) {
            throw ScanIncomplete::because($subject, "{$source} answered {$response->status()}");
        }

        $answer = $response->json();

        return is_array($answer) ? $answer : throw self::unexpected($subject, $source);
    }

    public static function unexpected(string $subject, string $source): ScanIncomplete
    {
        return ScanIncomplete::because($subject, "{$source} gave an unexpected answer");
    }

    /**
     * @param  array<string, string|int>  $query
     */
    private function get(string $subject, string $source, string $url, array $query): Response
    {
        try {
            return $this->http
                ->withUserAgent('trivy-for-laravel')
                ->acceptJson()
                ->connectTimeout(10)
                ->timeout(self::TIMEOUT_SECONDS)
                ->get($url, $query);
        } catch (Throwable) {
            throw ScanIncomplete::because($subject, "{$source} could not be reached");
        }
    }
}
