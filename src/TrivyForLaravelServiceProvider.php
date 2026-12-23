<?php

declare(strict_types=1);

namespace TrivyForLaravel;

use Illuminate\Http\Client\Factory;
use Illuminate\Support\ServiceProvider;

final class TrivyForLaravelServiceProvider extends ServiceProvider
{
    private const string CONFIG = __DIR__.'/../config/trivy-for-laravel.php';

    /**
     * The Telegram URL holds the token, so the HTTP client has no event dispatcher and is not built by the container:
     * tools that record requests hook into both.
     */
    public function register(): void
    {
        $this->mergeConfigFrom(self::CONFIG, 'trivy-for-laravel');
        $this->app->instance(ReportCommand::HTTP, new Factory);
        $this->app->bind(Kernel::class, static fn (): Kernel => new Kernel(php_uname('r'), php_uname('v')));
    }

    public function boot(): void
    {
        if (! $this->app->runningInConsole()) {
            return;
        }

        $this->publishes([self::CONFIG => $this->app->configPath('trivy-for-laravel.php')], 'trivy-for-laravel-config');
        $this->commands([ReportCommand::class]);
    }
}
