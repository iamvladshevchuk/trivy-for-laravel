<?php

declare(strict_types=1);

namespace TrivyForLaravel\Tests;

use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Process\PendingProcess;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Sleep;
use Orchestra\Testbench\TestCase as Orchestra;
use TrivyForLaravel\ReportCommand;
use TrivyForLaravel\TrivyForLaravelServiceProvider;

abstract class TestCase extends Orchestra
{
    protected const string TOKEN = '123456:secret-bot-token';

    protected const array APP = ['type' => 'rootfs', 'name' => 'App', 'path' => '/'];

    protected const array REDIS = ['type' => 'image', 'name' => 'Redis', 'image' => 'redis:pinned', 'candidate' => 'redis:candidate'];

    protected const array CHROME = ['type' => 'image', 'name' => 'Chrome', 'image' => 'chrome:pinned', 'candidate' => 'chrome:candidate'];

    protected const array MYSQL = ['type' => 'image', 'name' => 'MySQL', 'image' => 'mysql:pinned', 'candidate' => 'mysql:candidate'];

    protected Factory $http;

    protected function setUp(): void
    {
        parent::setUp();

        Exceptions::fake();
        Http::preventStrayRequests();
        $this->http = $this->app->make(ReportCommand::HTTP);
        $this->http->preventStrayRequests();
        Process::preventStrayProcesses();
        Sleep::fake();

        config()->set('trivy-for-laravel.name', 'Shop security');
        config()->set('trivy-for-laravel.cache_dir', '/var/cache/trivy');
        config()->set('trivy-for-laravel.telegram', ['token' => self::TOKEN, 'chat_id' => '-100200300', 'topic_id' => null]);
        config()->set('trivy-for-laravel.targets', [self::APP]);
    }

    protected function getPackageProviders($app): array
    {
        return [TrivyForLaravelServiceProvider::class];
    }

    /**
     * @param  array<string, mixed>  $scans  What Trivy answers for each path or image reference
     */
    protected function fakeTrivy(array $scans): void
    {
        config()->set('trivy-for-laravel.targets', array_values(array_filter(
            [self::APP, self::REDIS, self::CHROME, self::MYSQL],
            static fn (array $target): bool => array_key_exists($target['path'] ?? $target['image'], $scans),
        )));

        Process::fake(static function (PendingProcess $process) use ($scans): mixed {
            $scan = $scans[last((array) $process->command)];

            return is_callable($scan) ? $scan() : $scan;
        });
    }

    protected function fakeTelegram(): void
    {
        $this->http->fake(['api.telegram.org/*' => Http::response(['ok' => true])]);
    }

    protected function fixture(string $name): string
    {
        return (string) file_get_contents(__DIR__."/fixtures/{$name}.json");
    }

    /**
     * @return list<array<string, mixed>>
     */
    protected function sentMessages(): array
    {
        return $this->http
            ->recorded(static fn (Request $request): bool => str_starts_with($request->url(), 'https://api.telegram.org/'))
            ->map(static fn (array $pair): array => $pair[0]->data())->values()->all();
    }

    protected function assertSent(string ...$messages): void
    {
        $this->assertSame($messages, array_column($this->sentMessages(), 'text'));
    }
}
