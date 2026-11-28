<?php

declare(strict_types=1);

namespace OpcacheAudit\Migrator;

final class TenantPlan
{
    public function __construct(
        public readonly string $poolName,
        public readonly ?string $user,
        public readonly ?string $root,
        public readonly string $listen,
        /** @var list<string> */
        public readonly array $masterPids,
        /** @var array<string,string> */
        public readonly array $recommendedDirectives,
        /** @var list<string> */
        public readonly array $notes,
    ) {
    }

    public function toArray(): array
    {
        return [
            'pool' => $this->poolName,
            'user' => $this->user,
            'tenant_root' => $this->root,
            'listen' => $this->listen,
            'shared_master_pids' => $this->masterPids,
            'recommended_directives' => $this->recommendedDirectives,
            'notes' => $this->notes,
        ];
    }
}
