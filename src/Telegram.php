<?php

declare(strict_types=1);

namespace TrivyForLaravel;

use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Sleep;
use SensitiveParameter;
use Throwable;
use TrivyForLaravel\Exceptions\MessageNotSent;

final readonly class Telegram
{
    public const int MOST_CHARACTERS = 4096;

    private const int LONGEST_WAIT_SECONDS = 60;

    public function __construct(
        private Factory $http,
        #[SensitiveParameter]
        private string $token,
        private string $chatId,
        private ?int $topicId,
    ) {}

    /**
     * @throws MessageNotSent
     */
    public function send(string $html): void
    {
        $response = $this->post($html);

        if ($response->status() === 429) {
            $retryAfter = $response->json('parameters.retry_after');
            Sleep::for(min(is_int($retryAfter) ? max(1, $retryAfter) : 1, self::LONGEST_WAIT_SECONDS))->seconds();
            $response = $this->post($html);
        }

        if ($response->json('ok') !== true) {
            $description = $response->json('description');

            throw MessageNotSent::refused(
                $response->status(),
                str_replace($this->token, '[token]', is_string($description) ? $description : 'no description'),
            );
        }
    }

    /**
     * The URL holds the token and client exceptions quote the URL, so none of them may leave this method.
     */
    private function post(string $html): Response
    {
        try {
            return $this->http
                ->connectTimeout(5)
                ->timeout(15)
                ->withoutRedirecting()
                ->post("https://api.telegram.org/bot{$this->token}/sendMessage", array_filter([
                    'chat_id' => $this->chatId,
                    'message_thread_id' => $this->topicId,
                    'text' => $html,
                    'parse_mode' => 'HTML',
                ], static fn (int|string|null $value): bool => $value !== null));
        } catch (Throwable) {
            throw MessageNotSent::unreachable();
        }
    }
}
