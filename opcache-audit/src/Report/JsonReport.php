<?php

declare(strict_types=1);

namespace OpcacheAudit\Report;

use OpcacheAudit\Audit\AuditResult;

/**
 * Machine-readable JSON report. Stable shape; consumed by the migration planner
 * and suitable for a CI gate.
 */
final class JsonReport
{
    public function render(AuditResult $result): string
    {
        $payload = [
            'generated_at' => (new \DateTimeImmutable())->format(\DateTimeInterface::ATOM),
            'summary' => [
                'pools' => count($result->pools),
                'findings' => count($result->findings),
                'by_severity' => $result->countBySeverity(),
                'highest_severity' => $result->highestSeverity()?->value,
            ],
            'findings' => array_map(
                static fn ($f): array => $f->toArray(),
                $result->findings
            ),
            'pools' => array_map(
                static fn (array $entry): array => [
                    'config' => $entry['config'],
                    'name' => $entry['pool']->name,
                    'listen' => $entry['pool']->listen(),
                    'user' => $entry['pool']->user(),
                    'tenant_root' => $entry['pool']->tenantRoot(),
                    'directives' => $entry['pool']->directives,
                    'directive_sources' => $entry['pool']->sources,
                ],
                $result->pools
            ),
            'runtime' => $result->runtimeByPool(),
            'warnings' => $result->warnings,
        ];

        return json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR) . "\n";
    }
}
