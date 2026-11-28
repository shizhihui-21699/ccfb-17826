<?php

declare(strict_types=1);

namespace OpcacheAudit\Tests;

use OpcacheAudit\Fpm\FpmConfigParser;
use OpcacheAudit\Fpm\PoolDefinition;

/**
 * Zero-dependency test harness: enough to assert on parser and directive
 * resolution without pulling in PHPUnit for a security tool that should run
 * on a locked-down host.
 */
class TestCase
{
    private int $passed = 0;
    private int $failed = 0;
    /** @var list<string> */
    private array $failures = [];

    public function run(): int
    {
        $methods = array_filter(
            get_class_methods($this),
            static fn (string $m): bool => str_starts_with($m, 'test')
        );
        foreach ($methods as $method) {
            try {
                $this->{$method}();
                $this->passed++;
            } catch (\Throwable $e) {
                $this->fail($method, $e->getMessage());
            }
        }

        printf("%d passed, %d failed\n", $this->passed, $this->failed);
        foreach ($this->failures as $f) {
            fwrite(STDERR, "FAIL: {$f}\n");
        }
        return $this->failed === 0 ? 0 : 1;
    }

    protected function assertTrue(bool $cond, string $msg = ''): void
    {
        if (!$cond) {
            throw new \RuntimeException($msg !== '' ? $msg : 'expected true');
        }
    }

    protected function assertSame(mixed $expected, mixed $actual, string $msg = ''): void
    {
        if ($expected !== $actual) {
            throw new \RuntimeException(sprintf(
                '%sexpected %s, got %s',
                $msg !== '' ? $msg . ': ' : '',
                var_export($expected, true),
                var_export($actual, true)
            ));
        }
    }

    protected function assertContains(string $needle, string $haystack, string $msg = ''): void
    {
        if (!str_contains($haystack, $needle)) {
            throw new \RuntimeException(($msg !== '' ? $msg . ': ' : '') . "expected to contain '{$needle}'");
        }
    }

    private function fail(string $method, string $message): void
    {
        $this->failed++;
        $this->failures[] = "{$method}: {$message}";
    }

}
