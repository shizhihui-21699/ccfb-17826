<?php

declare(strict_types=1);

namespace OpcacheAudit\Migrator;

use OpcacheAudit\Audit\AuditResult;
use OpcacheAudit\Fpm\PoolDefinition;

/**
 * Builds a per-pool isolation migration plan.
 *
 * Design constraints, both from the brief and from what was verified locally:
 *
 *  1. Tenants must stop sharing compiled-script caches. Since SHM is per master
 *     (not per pool), this REQUIRES one master per tenant. There is no per-pool
 *     directive that achieves it under a shared master.
 *
 *  2. Turning sharing off must not make cold starts painful. We pay the compile
 *     cost once per worker at startup via opcache.preload (a master-level
 *     directive, which is exactly why one master per tenant also lets us preload
 *     a tenant-specific file list), and keep the file cache as a *secondary*
 *     warm start on a tenant-private directory.
 *
 *  3. Normal tenant deploys must take effect immediately. The plan makes this a
 *     symlink flip plus revalidate_path=1 AND realpath_cache_size=0 so that
 *     validate_timestamps=0 (deterministic cache) can coexist with instant
 *     rollout. Both settings are required: the realpath cache and OPcache's path
 *     index each pin the old release independently (verified matrix in
 *     docs/verified-behaviour.md §5).
 */
final class MigrationPlanner
{
    public function build(AuditResult $result): Plan
    {
        $tenants = [];
        foreach ($result->pools as $entry) {
            $tenants[] = $this->planTenant($entry['pool'], $result);
        }

        usort($tenants, static fn (TenantPlan $a, TenantPlan $b): int => strcmp($a->poolName, $b->poolName));

        return new Plan(
            tenants: $tenants,
            principles: $this->principles(),
            deployRules: $this->deployRules(),
        );
    }

    /**
     * @param array{config:string,pool:PoolDefinition} $entry
     */
    private function planTenant(PoolDefinition $pool, AuditResult $result): TenantPlan
    {
        $notes = [];
        $root = $pool->tenantRoot();
        $user = $pool->user() !== '' ? $pool->user() : null;
        if ($user === null) {
            $notes[] = 'No pool user is set. A per-tenant master must run as a dedicated user; set `user =` in the pool.';
        }

        $fileCacheBase = $root !== null ? $root . '/.opcache' : '/var/cache/opcache/' . $this->safeName($pool->name);
        $fileCache = $fileCacheBase . '/file-cache';
        $preloadDir = $fileCacheBase . '/preload';

        $directives = [
            'opcache.enable' => '1',
            'opcache.memory_consumption' => '128',
            'opcache.max_accelerated_files' => '20000',
            'opcache.validate_timestamps' => '0',
            'opcache.validate_permission' => '1',
            'opcache.validate_root' => '1',
            'opcache.restrict_api' => '/usr/local/lib/opcache-admin',
            'opcache.file_cache' => $fileCache,
            'opcache.file_cache_only' => '0',
            'opcache.file_cache_consistency_checks' => '1',
            'opcache.revalidate_path' => '1',
            'realpath_cache_size' => '0',
            'opcache.preload' => $preloadDir . '/preload.php',
            'opcache.preload_user' => $user ?? 'root',
        ];

        $notes[] = 'Run this pool in its own php-fpm master so OPcache allocates a dedicated shared-memory segment.';
        $notes[] = 'Symlink deploys are observed immediately only with BOTH opcache.revalidate_path=1 and realpath_cache_size=0 (verified 8-combination matrix); either alone is stale. In-place edits are not picked up.';
        $notes[] = 'opcache.preload is a master-level directive; keep it in the master\'s php.ini, not the pool section.';
        $notes[] = 'The file cache is secondary (fallback warm start); keep it 0700 and owned by the pool user.';
        if ($root === null) {
            $notes[] = 'Tenant root could not be inferred; the file-cache and preload paths above are placeholders — set them deliberately.';
        }

        return new TenantPlan(
            poolName: $pool->name,
            user: $user,
            root: $root,
            listen: $pool->listen(),
            masterPids: $this->sharedMasterPids($pool->name, $result),
            recommendedDirectives: $directives,
            notes: $notes,
        );
    }

    /** @return list<int> */
    private function sharedMasterPids(string $poolName, AuditResult $result): array
    {
        $pids = [];
        $tree = new \OpcacheAudit\Fpm\ProcessTree();
        foreach ($tree->masters() as $master) {
            if (in_array($poolName, $master['pools'], true)) {
                $pids[] = $master['pid'];
            }
        }
        return $pids;
    }

    private function safeName(string $name): string
    {
        return preg_replace('/[^A-Za-z0-9_.-]/', '_', $name) ?? 'pool';
    }

    /** @return list<string> */
    private function principles(): array
    {
        return [
            'One tenant = one php-fpm master. OPcache shares its segment across every pool under a master; no per-pool directive isolates it.',
            'Keep the compiled cache deterministic: validate_timestamps=0 so a release cannot half-update between requests.',
            'Defence in depth on validation: validate_permission=1 and validate_root=1 so even a mistaken shared path cannot serve unreadable bytecode.',
            'The file cache is a trust boundary: per-tenant directory, 0700, owned by the pool user, and outside any world-writable parent.',
            'Deploy is an atomic symlink flip, not an in-place edit, so validate_timestamps=0 is compatible with instant rollout.',
            'Preload each tenant\'s hot files at master start so the first request after a reload does not pay compilation.',
        ];
    }

    /** @return list<string> */
    private function deployRules(): array
    {
        return [
            'Release layout: releases/<timestamp>/ containing the full tree; www/current is a symlink to the live release.',
            'Deploy: unpack the new release, run any migrations, then atomically swap www/current -> releases/<new> (rename(2), not delete+create).',
            'Because opcache.revalidate_path=1 and realpath_cache_size=0 are both set, each worker re-resolves www/current on the next request and sees the flip immediately; no signal needed.',
            'If a pool cannot use realpath_cache_size=0, deploy must instead send SIGUSR2 to that pool\'s master (graceful reload); accept the one-time cold start unless preload is configured.',
            'Preload is built from the release at package time (a generated preload.php listing the release\'s hot files) so the reloaded master warms without a request.',
            'Never deploy by overwriting files in place under validate_timestamps=0: workers will keep serving the old bytecode until reload.',
            'The file cache directory is wiped on release promotion by the deploy job (it is only a warm-start fallback and is path-keyed, not content-keyed).',
        ];
    }

    public function renderConsole(Plan $plan, bool $useColor): string
    {
        $bold = static fn (string $s): string => $useColor ? "\033[1m{$s}\033[0m" : $s;
        $out = [];
        $out[] = $bold('Per-tenant OPcache isolation migration plan');
        $out[] = '';

        $out[] = $bold('Principles');
        foreach ($plan->principles as $p) {
            $out[] = '  - ' . $p;
        }
        $out[] = '';

        $out[] = $bold('Deploy procedure (shared by all tenants)');
        foreach ($plan->deployRules as $r) {
            $out[] = '  - ' . $r;
        }
        $out[] = '';

        foreach ($plan->tenants as $t) {
            $out[] = $bold('Pool: ' . $t->poolName);
            $out[] = '  user: ' . ($t->user ?? '(unset)') . '    tenant root: ' . ($t->root ?? '(unknown)') . '    listen: ' . ($t->listen ?: '(unset)');
            if ($t->masterPids !== []) {
                $out[] = '  currently served by master PID(s): ' . implode(', ', $t->masterPids);
            }
            $out[] = '  recommended directives:';
            foreach ($t->recommendedDirectives as $k => $v) {
                $out[] = sprintf('    %-40s %s', $k, $v);
            }
            $out[] = '  notes:';
            foreach ($t->notes as $n) {
                $out[] = '    · ' . $n;
            }
            $out[] = '';
        }

        return implode("\n", $out) . "\n";
    }

    public function renderJson(Plan $plan): string
    {
        return json_encode([
            'principles' => $plan->principles,
            'deploy_rules' => $plan->deployRules,
            'tenants' => array_map(static fn (TenantPlan $t): array => $t->toArray(), $plan->tenants),
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    }

    /**
     * Write one php-fpm master config, php.ini and preload stub per tenant.
     *
     * The generated set is self-consistent: the .php.ini points at the preload
     * stub written alongside it, so `php-fpm -tt -y <conf> -c <ini>` validates
     * the files as written. Install them into their final locations afterwards.
     *
     * @return list<string> paths written
     */
    public function writeFiles(Plan $plan, string $outDir): array
    {
        if (!is_dir($outDir) && !@mkdir($outDir, 0700, true) && !is_dir($outDir)) {
            throw new \RuntimeException("Cannot create output directory: {$outDir}");
        }

        $outDir = rtrim($outDir, '/');
        $written = [];
        foreach ($plan->tenants as $t) {
            $name = $this->safeName($t->poolName);
            $masterPath = "{$outDir}/{$name}.fpm.conf";
            $iniPath = "{$outDir}/{$name}.php.ini";
            $preloadPath = "{$outDir}/{$name}.preload.php";

            file_put_contents($masterPath, $this->renderMasterConfig($t));
            file_put_contents($iniPath, $this->renderIni($t, $preloadPath));
            file_put_contents($preloadPath, $this->renderPreloadStub($t));

            $written[] = $masterPath;
            $written[] = $iniPath;
            $written[] = $preloadPath;
        }
        return $written;
    }

    private function renderMasterConfig(TenantPlan $t): string
    {
        $name = $this->safeName($t->poolName);
        $listen = $t->listen !== '' ? $t->listen : '/run/php-fpm/' . $name . '.sock';
        $user = $t->user ?? 'www-data';
        $group = 'www-data';

        $lines = [];
        $lines[] = '; Generated by opcache-audit. One master per tenant.';
        $lines[] = '; Keep opcache.preload / preload_user in the sibling .php.ini — they are master-level.';
        $lines[] = '[global]';
        $lines[] = 'pid = /run/php-fpm/' . $name . '.pid';
        $lines[] = 'error_log = /var/log/php-fpm/' . $name . '.log';
        $lines[] = 'daemonize = yes';
        $lines[] = '';
        $lines[] = '[' . $t->poolName . ']';
        $lines[] = 'listen = ' . $listen;
        $lines[] = 'user = ' . $user;
        $lines[] = 'group = ' . $group;
        $lines[] = 'pm = dynamic';
        $lines[] = 'pm.max_children = 10';
        $lines[] = 'pm.start_servers = 2';
        $lines[] = 'pm.min_spare_servers = 1';
        $lines[] = 'pm.max_spare_servers = 3';
        $lines[] = 'clear_env = yes';
        if ($t->root !== null) {
            $lines[] = 'chdir = ' . $t->root;
            $lines[] = 'php_admin_value[open_basedir] = ' . $t->root;
            $lines[] = 'php_admin_value[doc_root] = ' . $t->root;
        }
        $lines[] = '';
        $lines[] = '; --- OPcache isolation directives (per-pool) ---';
        foreach ($t->recommendedDirectives as $k => $v) {
            if ($k === 'opcache.preload' || $k === 'opcache.preload_user') {
                continue; // master-level, in .php.ini
            }
            $lines[] = $this->adminLine($k, $v);
        }
        $lines[] = '';
        return implode("\n", $lines);
    }

    private function adminLine(string $key, string $value): string
    {
        // Booleans use php_admin_flag in real configs; php_admin_value also works.
        return sprintf('php_admin_value[%s] = %s', $key, $value);
    }

    private function renderIni(TenantPlan $t, string $preloadPath): string
    {
        $preloadUser = $t->recommendedDirectives['opcache.preload_user'] ?? 'root';
        $lines = [];
        $lines[] = '; Generated by opcache-audit. Pass with: php-fpm -c <this file> -y <master.conf>';
        $lines[] = '; Move opcache.preload/preload_user into the system php.ini if this master';
        $lines[] = '; must also honour other system-wide settings.';
        $lines[] = '[opcache]';
        $lines[] = 'opcache.enable = 1';
        $lines[] = 'opcache.preload = ' . $preloadPath;
        $lines[] = 'opcache.preload_user = ' . $preloadUser;
        $lines[] = '';
        return implode("\n", $lines);
    }

    private function renderPreloadStub(TenantPlan $t): string
    {
        $root = $t->root ?? '/srv/unknown';
        $lines = [];
        $lines[] = '<?php';
        $lines[] = '// Generated by opcache-audit for pool: ' . $t->poolName;
        $lines[] = '// Replace $root with the tenant\'s live release directory at package time';
        $lines[] = '// (e.g. the target of www/current) so preload tracks deploys.';
        $lines[] = '$root = ' . var_export($root, true) . ';';
        $lines[] = 'if (is_dir($root . \'/app\')) {';
        $lines[] = '    $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root . \'/app\'));';
        $lines[] = '    foreach ($iterator as $file) {';
        $lines[] = '        if ($file->isFile() && $file->getExtension() === \'php\') {';
        $lines[] = '            try { opcache_compile_file($file->getPathname()); } catch (Throwable $e) {}';
        $lines[] = '        }';
        $lines[] = '    }';
        $lines[] = '}';
        $lines[] = '';
        return implode("\n", $lines);
    }
}
