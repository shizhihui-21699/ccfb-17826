<?php

declare(strict_types=1);

namespace OpcacheAudit\Audit;

final class AuditResult
{
    /**
     * @param list<Finding> $findings
     * @param list<array{config:string,pool:\OpcacheAudit\Fpm\PoolDefinition}> $pools
     * @param array<string,array> $runtime
     * @param list<string> $warnings
     */
    public function __construct(
        public readonly array $findings,
        public readonly array $pools,
        public readonly array $runtime,
        public readonly array $warnings,
    ) {
    }

    public function highestSeverity(): ?Severity
    {
        $max = null;
        foreach ($this->findings as $f) {
            if ($max === null || $f->severity->weight() > $max->weight()) {
                $max = $f->severity;
            }
        }
        return $max;
    }

    /** @return list<Finding> */
    public function findingsAtLeast(Severity $severity): array
    {
        return array_values(array_filter(
            $this->findings,
            static fn (Finding $f): bool => $f->severity->weight() >= $severity->weight()
        ));
    }

    public function countBySeverity(): array
    {
        $counts = [];
        foreach (Severity::cases() as $case) {
            $counts[$case->value] = 0;
        }
        foreach ($this->findings as $f) {
            $counts[$f->severity->value]++;
        }
        return $counts;
    }

    /**
     * Runtime data for a pool, keyed by config path + pool name.
     *
     * @return array<string,array>
     */
    public function runtimeByPool(): array
    {
        $out = [];
        foreach ($this->runtime as $key => $result) {
            $out[$key] = $result['data'] ?? ['error' => $result['error'] ?? 'no data'];
        }
        return $out;
    }
}
