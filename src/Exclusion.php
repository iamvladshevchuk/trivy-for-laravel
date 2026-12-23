<?php

declare(strict_types=1);

namespace TrivyForLaravel;

use TrivyForLaravel\Exceptions\InvalidConfiguration;

final readonly class Exclusion
{
    private function __construct(private string $vulnerability, private string $package) {}

    /**
     * @throws InvalidConfiguration
     */
    public static function read(Section $settings): self
    {
        $settings->allow(['id', 'package', 'reason']);
        $settings->text('reason', expected: 'the reason why this vulnerability does not apply');

        return new self(
            $settings->text('id', '/^[\w.:-]+$/D', 'one vulnerability ID'),
            $settings->text('package', '/^\S+$/D', 'one package name'),
        );
    }

    public function covers(Finding $finding): bool
    {
        return $finding->vulnerability === $this->vulnerability && $finding->package === $this->package;
    }
}
