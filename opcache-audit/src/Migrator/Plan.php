<?php

declare(strict_types=1);

namespace OpcacheAudit\Migrator;

/**
 * A migration plan: per-tenant pool definitions plus the operational rules that
 * make the plan safe (deploy, preload, cache dir, reload).
 */
final class Plan
{
    /**
     * @param list<TenantPlan> $tenants
     * @param list<string> $principles
     * @param list<string> $deployRules
     */
    public function __construct(
        public readonly array $tenants,
        public readonly array $principles,
        public readonly array $deployRules,
    ) {
    }
}
