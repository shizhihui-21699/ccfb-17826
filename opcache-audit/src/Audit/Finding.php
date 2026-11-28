<?php

declare(strict_types=1);

namespace OpcacheAudit\Audit;

/**
 * One audit finding.
 */
final class Finding
{
    /**
     * @param list<string> $pools
     * @param list<string> $evidence
     * @param list<string> $remediation
     */
    public function __construct(
        public readonly string $id,
        public readonly Severity $severity,
        public readonly string $title,
        public readonly string $detail,
        public readonly array $pools = [],
        public readonly array $evidence = [],
        public readonly array $remediation = [],
    ) {
    }

    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'severity' => $this->severity->value,
            'title' => $this->title,
            'detail' => $this->detail,
            'pools' => $this->pools,
            'evidence' => $this->evidence,
            'remediation' => $this->remediation,
        ];
    }
}
