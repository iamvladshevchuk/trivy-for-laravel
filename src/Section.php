<?php

declare(strict_types=1);

namespace TrivyForLaravel;

use SensitiveParameter;
use TrivyForLaravel\Exceptions\InvalidConfiguration;

/**
 * One array of the config file. It names the key of a wrong value, never the value.
 */
final readonly class Section
{
    /**
     * @param  array<array-key, mixed>  $values
     */
    private function __construct(#[SensitiveParameter] private array $values, private string $path) {}

    public static function at(string $path, #[SensitiveParameter] mixed $values): self
    {
        return is_array($values) ? new self($values, $path) : throw InvalidConfiguration::at($path, 'an array');
    }

    public function section(string $key): self
    {
        return self::at($this->key($key), $this->values[$key] ?? null);
    }

    /**
     * @return non-empty-list<self>
     */
    public function sections(string $key): array
    {
        $sections = $this->optionalSections($key);

        return $sections === [] ? throw $this->invalid($key, 'a list with at least one entry') : $sections;
    }

    /**
     * @return list<self>
     */
    public function optionalSections(string $key): array
    {
        $sections = [];

        foreach ($this->list($key) as $index => $values) {
            $sections[] = self::at($this->key("{$key}.{$index}"), $values);
        }

        return $sections;
    }

    public function text(string $key, string $pattern = '/\S/', string $expected = 'a non-empty string'): string
    {
        $value = $this->values[$key] ?? null;
        $value = is_int($value) ? (string) $value : $value;

        return is_string($value) && preg_match($pattern, $value) === 1 ? $value : throw $this->invalid($key, $expected);
    }

    public function number(string $key): int
    {
        return (int) $this->text($key, '/^[1-9]\d{0,17}$/D', 'a positive whole number');
    }

    public function optionalNumber(string $key): ?int
    {
        return in_array($this->values[$key] ?? null, [null, ''], true) ? null : $this->number($key);
    }

    /**
     * @return list<string>
     */
    public function texts(string $key): array
    {
        $texts = [];

        foreach ($this->list($key) as $text) {
            $texts[] = is_string($text) && trim($text) !== '' ? $text : throw $this->invalid($key, 'a list of non-empty strings');
        }

        return $texts;
    }

    /**
     * @param  list<string>  $keys
     */
    public function allow(array $keys): void
    {
        foreach (array_diff(array_keys($this->values), $keys) as $key) {
            throw $this->invalid((string) $key, 'removed: it is not a known option');
        }
    }

    public function invalid(string $key, string $expected): InvalidConfiguration
    {
        return InvalidConfiguration::at($this->key($key), $expected);
    }

    /**
     * @return list<mixed>
     */
    private function list(string $key): array
    {
        $values = $this->values[$key] ?? [];

        return is_array($values) ? array_values($values) : throw $this->invalid($key, 'a list');
    }

    private function key(string $key): string
    {
        return "{$this->path}.{$key}";
    }
}
