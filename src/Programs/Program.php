<?php

declare(strict_types=1);

namespace TrivyForLaravel\Programs;

enum Program: string
{
    case Php = 'php';
    case Redis = 'redis';
    case Mysql = 'mysql';
    case Chrome = 'chrome';

    public function label(): string
    {
        return match ($this) {
            self::Php => 'PHP',
            self::Redis => 'Redis',
            self::Mysql => 'MySQL',
            self::Chrome => 'Chrome',
        };
    }

    public function vulnerableVersion(): string
    {
        return match ($this) {
            self::Php => '8.0.0',
            self::Redis => '7.0.0',
            self::Mysql => '8.0.30',
            self::Chrome => '120.0.6099.62',
        };
    }
}
