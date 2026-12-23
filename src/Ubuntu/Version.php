<?php

declare(strict_types=1);

namespace TrivyForLaravel\Ubuntu;

final readonly class Version
{
    private const string PATTERN = '/^(?:(\d+):)?(\d[A-Za-z0-9.+~-]*?)(?:-([A-Za-z0-9.+~]+))?$/D';

    private function __construct(private string $epoch, private string $upstream, private string $revision) {}

    public static function read(string $version): ?self
    {
        return preg_match(self::PATTERN, $version, $parts, PREG_UNMATCHED_AS_NULL) === 1
            ? new self((string) $parts[1], (string) $parts[2], (string) $parts[3])
            : null;
    }

    public function isAtMost(self $other): bool
    {
        $order = self::compareNumbers($this->epoch, $other->epoch)
            ?: self::compare($this->upstream, $other->upstream)
            ?: self::compare($this->revision, $other->revision);

        return $order <= 0;
    }

    private static function compare(string $left, string $right): int
    {
        while ($left !== '' || $right !== '') {
            [$leftText, $leftNumber, $left] = self::split($left);
            [$rightText, $rightNumber, $right] = self::split($right);
            $order = self::compareTexts($leftText, $rightText) ?: self::compareNumbers($leftNumber, $rightNumber);

            if ($order !== 0) {
                return $order;
            }
        }

        return 0;
    }

    /**
     * @return array{string, string, string}
     */
    private static function split(string $version): array
    {
        $text = strcspn($version, '0123456789');
        $number = strspn($version, '0123456789', $text);

        return [substr($version, 0, $text), substr($version, $text, $number), substr($version, $text + $number)];
    }

    private static function compareTexts(string $left, string $right): int
    {
        for ($index = 0; $index < max(strlen($left), strlen($right)); $index++) {
            $order = self::weight($left[$index] ?? '') <=> self::weight($right[$index] ?? '');

            if ($order !== 0) {
                return $order;
            }
        }

        return 0;
    }

    private static function compareNumbers(string $left, string $right): int
    {
        $left = ltrim($left, '0');
        $right = ltrim($right, '0');

        return strlen($left) <=> strlen($right) ?: strcmp($left, $right);
    }

    private static function weight(string $character): int
    {
        return match (true) {
            $character === '' => 0,
            $character === '~' => -1,
            ctype_alpha($character) => ord($character),
            default => ord($character) + 256,
        };
    }
}
