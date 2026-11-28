<?php

declare(strict_types=1);

namespace OpcacheAudit\Audit;

/**
 * Severity levels for audit findings.
 *
 * Coarse on purpose: the tool's job is to make three things legible — whether
 * tenants share a segment, whether the file cache is a trust boundary, and
 * whether a deploy strategy preserves instant rollout under the isolation you
 * adopt — not to grade every nuance.
 */
enum Severity: string
{
    case Critical = 'critical';
    case High = 'high';
    case Medium = 'medium';
    case Low = 'low';
    case Info = 'info';

    public function weight(): int
    {
        return match ($this) {
            self::Critical => 5,
            self::High => 4,
            self::Medium => 3,
            self::Low => 2,
            self::Info => 1,
        };
    }

    public function label(): string
    {
        return match ($this) {
            self::Critical => 'CRITICAL',
            self::High => 'HIGH',
            self::Medium => 'MEDIUM',
            self::Low => 'LOW',
            self::Info => 'INFO',
        };
    }
}
