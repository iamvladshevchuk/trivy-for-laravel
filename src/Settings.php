<?php

declare(strict_types=1);

namespace TrivyForLaravel;

use Illuminate\Contracts\Config\Repository;
use SensitiveParameter;
use TrivyForLaravel\Targets\Target;

final readonly class Settings
{
    /**
     * @param  non-empty-list<Target>  $targets
     */
    private function __construct(
        public string $name,
        public string $binary,
        public string $cacheDirectory,
        public int $timeout,
        #[SensitiveParameter]
        public string $token,
        public string $chatId,
        public ?int $topicId,
        public array $targets,
    ) {}

    public static function read(Repository $config): self
    {
        $settings = Section::at('trivy-for-laravel', $config->get('trivy-for-laravel'));
        $telegram = $settings->section('telegram');

        return new self(
            $settings->text('name'),
            $settings->text('binary'),
            $settings->text('cache_dir'),
            $settings->number('timeout'),
            $telegram->text('token', '/^\d+:[\w-]+$/D', 'a Telegram bot token'),
            $telegram->text('chat_id'),
            $telegram->optionalNumber('topic_id'),
            array_map(Target::read(...), $settings->sections('targets')),
        );
    }
}
