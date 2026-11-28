<?php

declare(strict_types=1);

namespace OpcacheAudit\Audit;

use OpcacheAudit\Fpm\FpmConfigParser;
use OpcacheAudit\Fpm\PoolDefinition;
use OpcacheAudit\Fpm\ProcessTree;
use OpcacheAudit\Probe\ProbeRunner;

/**
 * Runs a full isolation audit over one or more php-fpm configurations.
 *
 * The audit has two independent evidence sources and refuses to blur them:
 *
 *  -  STRUCTURAL (static, no execution): which pools are defined, under which
 *     master, with what OPcache directives. This alone proves SHM sharing when
 *     pools share a master, because the segment is created before fork().
 *
 *  -  RUNTIME (executes the probe inside each pool): the effective directives,
 *     whether a pool can see another pool's compiled scripts, the start_time
 *     that identifies the shared segment, and directory permission posture.
 *
 * A finding that rests on runtime evidence says so and quotes it.
 */
final class Engine
{
    private FpmConfigParser $parser;
    private ProcessTree $processTree;

    /** @var list<string> */
    private array $warnings = [];

    public function __construct(
        private readonly ?ProbeRunner $probeRunner = null,
        private readonly int $maxShmListing = 50000,
    ) {
        $this->parser = new FpmConfigParser();
        $this->processTree = new ProcessTree();
    }

    /** @return list<string> */
    public function warnings(): array
    {
        return $this->warnings;
    }

    /**
     * @param list<string> $configPaths
     * @return AuditResult
     */
    public function audit(array $configPaths, bool $runRuntime = true): AuditResult
    {
        $this->warnings = [];
        $findings = [];

        $configs = [];
        foreach ($configPaths as $path) {
            try {
                $configs[$path] = $this->parser->parseFile($path);
            } catch (\Throwable $e) {
                $this->warnings[] = $e->getMessage();
            }
            foreach ($configs[$path]['warnings'] ?? [] as $w) {
                $this->warnings[] = "{$path}: {$w}";
            }
        }

        // Build pool definitions. The parser maps [global] keys to $global and
        // never emits a "global" pool, so every entry here is a real pool.
        $pools = [];
        foreach ($configs as $path => $cfg) {
            foreach ($cfg['pools'] as $name => $section) {
                $pools[] = [
                    'config' => $path,
                    'pool' => PoolDefinition::fromSection($name, $section, $cfg['global']),
                ];
            }
        }

        if ($pools === []) {
            $this->warnings[] = 'No php-fpm pools were found in the supplied configuration files.';
        }

        $runtime = $runRuntime ? $this->collectRuntime($pools) : [];

        $findings = array_merge(
            $this->checkSharedSegment($pools, $runtime, $configs),
            $this->checkCrossTenantHits($pools, $runtime),
            $this->checkValidationDirectives($pools, $runtime),
            $this->checkApiRestriction($pools, $runtime),
            $this->checkFileCache($pools, $runtime),
            $this->checkDeployStrategy($pools, $runtime),
        );

        usort($findings, static function (Finding $a, Finding $b): int {
            return $b->severity->weight() <=> $a->severity->weight()
                ?: strcmp($a->id, $b->id);
        });

        return new AuditResult($findings, $pools, $runtime, $this->warnings);
    }

    /**
     * @param list<array{config:string,pool:PoolDefinition}> $pools
     * @return array<string,array> pool key => probe result
     */
    private function collectRuntime(array $pools): array
    {
        $runtime = [];
        if ($this->probeRunner === null) {
            return $runtime;
        }

        foreach ($pools as $entry) {
            $pool = $entry['pool'];
            $key = $this->poolKey($entry);
            $result = $this->probeRunner->run($pool, [
                'checks' => ['runtime', 'file_cache_dir'],
                'paths' => [],
                'file_cache_dir' => $pool->fileCache(),
            ]);
            $runtime[$key] = $result;
            if (!$result['ok']) {
                $this->warnings[] = "Runtime probe for pool '{$pool->name}' failed: {$result['error']}";
            }
        }

        // Second pass: ask each reachable pool to list its shared-memory scripts,
        // so we can detect cross-tenant paths without guessing them.
        foreach ($pools as $entry) {
            $pool = $entry['pool'];
            $key = $this->poolKey($entry);
            if (!($runtime[$key]['ok'] ?? false)) {
                continue;
            }
            $result = $this->probeRunner->run($pool, [
                'checks' => ['inventory'],
                'paths' => [],
                'file_cache_dir' => '',
            ]);
            if ($result['ok']) {
                $runtime[$key]['inventory'] = $result['data'];
            }
            $this->probeRunner->cleanup($pool);
        }

        return $runtime;
    }

    /** @param array{config:string,pool:PoolDefinition} $entry */
    private function poolKey(array $entry): string
    {
        return $entry['config'] . '#' . $entry['pool']->name;
    }

    /**
     * @param list<array{config:string,pool:PoolDefinition}> $pools
     * @param array<string,array> $runtime
     * @return list<Finding>
     */
    private function checkSharedSegment(array $pools, array $runtime, array $configs): array
    {
        $findings = [];

        // Runtime start_time equality is the strongest signal, but two unrelated
        // masters can start in the same second, so we must also confirm the pools
        // belong to the same master (same parent PID). Group by the pair.
        $bySegment = [];
        foreach ($pools as $entry) {
            $data = $runtime[$this->poolKey($entry)]['data']['runtime'] ?? null;
            $st = $data['start_time'] ?? null;
            $ppid = $data['ppid'] ?? null;
            if ($st !== null && $ppid !== null) {
                $bySegment[$ppid . '@' . $st][] = [
                    'entry' => $entry,
                    'start_time' => $st,
                    'ppid' => $ppid,
                ];
            }
        }

        foreach ($bySegment as $group) {
            if (count($group) < 2) {
                continue;
            }
            $names = array_map(static fn (array $e): string => $e['entry']['pool']->name, $group);
            $entries = array_map(static fn (array $e): array => $e['entry'], $group);
            $tenants = array_values(array_unique(array_map(
                static fn (array $e): string => $e['pool']->user() ?: '(same user)',
                $entries
            )));
            // Only call it a tenant-isolation problem if the pools are actually
            // meant to isolate different users or roots.
            $distinctRoots = array_values(array_unique(array_filter(array_map(
                static fn (array $e): ?string => $e['pool']->tenantRoot(),
                $entries
            ))));

            $findings[] = new Finding(
                id: 'OPCACHE-SHARED-SEGMENT',
                severity: Severity::Critical,
                title: 'Pools share one OPcache shared-memory segment',
                detail: sprintf(
                    'Pools %s are forked by one php-fpm master (ppid %s) and report an identical opcache '
                    . 'start_time (%s), so they share a single OPcache shared-memory segment. Any script any '
                    . 'of these pools compiles becomes visible to all of them. This is the root cause of '
                    . 'cross-tenant compiled-script hits: with opcache.validate_permission=0 (the default) a '
                    . 'cached hit is served without re-checking the source file\'s readability, so a tenant can '
                    . 'execute bytecode compiled from another tenant\'s file even when that file is not readable to it.',
                    implode(', ', $names),
                    (string) $group[0]['ppid'],
                    (string) $group[0]['start_time']
                ),
                pools: $names,
                evidence: array_merge(
                    [$this->evidenceLine('runtime start_time', (string) $group[0]['start_time'])],
                    $this->runtimeLines($entries, $runtime),
                    $distinctRoots !== [] ? ['tenant roots: ' . implode(', ', $distinctRoots)] : [],
                    $tenants !== [] ? ['pool users: ' . implode(', ', $tenants)] : []
                ),
                remediation: [
                    'Give every tenant its own php-fpm master (one pool per master). A shared master always shares OPcache SHM regardless of per-pool opcache.* settings.',
                    'Do not rely on opcache.lockfile_path to separate pools under one master: the segment is created before fork() and inherited.',
                ],
            );
        }

        // Structural evidence from the configuration itself: one php-fpm.conf
        // defines exactly one master, and every [pool] in that file is forked
        // from it. So any config file with two or more pools shares one segment
        // by construction, whether or not the process is currently running.
        foreach ($configs as $path => $cfg) {
            $names = array_keys($cfg['pools']);
            if (count($names) < 2) {
                continue;
            }
            if ($this->alreadyReported($findings, $names)) {
                continue;
            }
            $findings[] = new Finding(
                id: 'OPCACHE-SHARED-MASTER-CONFIG',
                severity: Severity::Critical,
                title: 'One master, many pools: OPcache SHM is shared by construction',
                detail: sprintf(
                    'Configuration %s defines %d pools (%s) for a single php-fpm master. OPcache allocates '
                    . 'its shared-memory segment in the master before fork(), so all of these pools read and '
                    . 'write one compiled-script cache keyed by script path. Where two tenants have a script '
                    . 'at the same absolute path, one hits the other\'s compiled bytecode — and with the '
                    . 'default opcache.validate_permission=0 a cache hit is served without re-checking that '
                    . 'the source file is readable. This is the core cross-tenant exposure.',
                    $path,
                    count($names),
                    implode(', ', $names)
                ),
                pools: $names,
                evidence: [
                    $this->evidenceLine('config', $path),
                    $this->evidenceLine('pools in one master', implode(', ', $names)),
                ],
                remediation: [
                    'Split each tenant onto its own php-fpm master so each gets its own OPcache segment.',
                    'Per-pool opcache.* settings cannot separate the segment; opcache.lockfile_path cannot either.',
                ],
            );
        }

        // Structural fallback: pools under one master share SHM even if the
        // runtime probe could not reach them.
        $masters = $this->processTree->masters();
        foreach ($masters as $master) {
            if (count($master['pools']) < 2) {
                continue;
            }
            if ($this->alreadyReported($findings, $master['pools'])) {
                continue;
            }
            $findings[] = new Finding(
                id: 'OPCACHE-SHARED-SEGMENT-STATIC',
                severity: Severity::Critical,
                title: 'Multiple pools are served by a single php-fpm master',
                detail: sprintf(
                    'php-fpm master PID %d (%s) serves pools %s. OPcache allocates its shared segment in the '
                    . 'master before forking workers, so every pool under one master shares that segment. '
                    . 'Even when runtime probing is unavailable, this structure means the pools do not have '
                    . 'isolated compiled-script caches.',
                    $master['pid'],
                    $master['config'] ?? 'unknown config',
                    implode(', ', $master['pools'])
                ),
                pools: $master['pools'],
                evidence: [
                    $this->evidenceLine('master pid', (string) $master['pid']),
                    $this->evidenceLine('config', $master['config'] ?? '(unknown)'),
                ],
                remediation: [
                    'Split each tenant onto its own php-fpm master so the OS gives each its own OPcache segment.',
                ],
            );
        }

        return $findings;
    }

    /**
     * @param list<array{config:string,pool:PoolDefinition}> $group
     */
    private function runtimeLines(array $group, array $runtime): array
    {
        $lines = [];
        foreach ($group as $entry) {
            $key = $this->poolKey($entry);
            $rt = $runtime[$key]['data']['runtime'] ?? null;
            if ($rt === null) {
                $lines[] = sprintf('%s: runtime probe unavailable', $entry['pool']->name);
                continue;
            }
            $lines[] = sprintf(
                '%s: pid=%s ppid=%s start_time=%s file_cache=%s',
                $entry['pool']->name,
                (string) ($rt['pid'] ?? '?'),
                (string) ($rt['ppid'] ?? '?'),
                (string) ($rt['start_time'] ?? '?'),
                (string) (($rt['directives']['opcache.file_cache'] ?? '') ?: '(none)')
            );
        }
        return $lines;
    }

    /**
     * Direct evidence of cross-tenant hits: a pool's shared-segment script list
     * contains a path that belongs to a *different* pool's tenant root.
     *
     * This is the smoking gun the brief describes (tenant A reading tenant B's
     * config). It is only observable at runtime because it depends on what each
     * pool has actually compiled.
     *
     * @param list<array{config:string,pool:PoolDefinition}> $pools
     * @param array<string,array> $runtime
     * @return list<Finding>
     */
    private function checkCrossTenantHits(array $pools, array $runtime): array
    {
        $roots = [];
        foreach ($pools as $entry) {
            $root = $entry['pool']->tenantRoot();
            if ($root !== null) {
                $roots[$entry['pool']->name] = rtrim($root, '/');
            }
        }
        if (count($roots) < 2) {
            return [];
        }

        $hits = []; // foreign path => list of pool names that see it
        $seenBy = [];
        foreach ($pools as $entry) {
            $key = $this->poolKey($entry);
            $inventory = $runtime[$key]['inventory'] ?? null;
            if (!is_array($inventory)) {
                continue;
            }
            $scripts = $inventory['shm_scripts'] ?? $inventory['data']['shm_scripts'] ?? [];
            if (!is_array($scripts)) {
                continue;
            }
            $ownRoot = $roots[$entry['pool']->name];
            foreach ($scripts as $script) {
                $script = (string) $script;
                if ($script === '') {
                    continue;
                }
                // The auditor's own probe file lives in tenant space when the
                // pool's open_basedir forced us to place it there; it is not
                // tenant code and must not count as a cross-tenant hit.
                if (str_contains($script, '/.opcache-audit/')) {
                    continue;
                }
                // Is this script under some *other* pool's tenant root?
                foreach ($roots as $otherName => $otherRoot) {
                    if ($otherName === $entry['pool']->name) {
                        continue;
                    }
                    if ($script === $otherRoot || str_starts_with($script, $otherRoot . '/')) {
                        $hits[$script][$entry['pool']->name] = $otherName;
                        break;
                    }
                }
            }
        }

        if ($hits === []) {
            return [];
        }

        $pools = [];
        $evidence = [];
        foreach ($hits as $path => $byPool) {
            foreach ($byPool as $seer => $owner) {
                $pools[] = $seer;
                $evidence[] = sprintf('%s (pool "%s") sees %s (belongs to pool "%s")', $seer, $seer, $path, $owner);
            }
        }
        $pools = array_values(array_unique($pools));

        return [new Finding(
            id: 'OPCACHE-CROSS-TENANT-HIT',
            severity: Severity::Critical,
            title: 'A pool\'s cache contains another tenant\'s scripts',
            detail: 'Live shared-memory inventories show scripts compiled by one tenant visible in another '
                . 'tenant\'s pool. This is direct evidence of a cross-tenant compiled-script hit, not merely a '
                . 'shared segment: the pools have already served each other\'s code paths.',
            pools: $pools,
            evidence: array_slice($evidence, 0, 50),
            remediation: [
                'Treat the affected tenants as potentially exposed: assume bytecode compiled from their files may have been executed elsewhere.',
                'Split onto one master per tenant and set validate_permission=1.',
            ],
        )];
    }

    /**
     * @param list<array{config:string,pool:PoolDefinition}> $pools
     * @param array<string,array> $runtime
     * @return list<Finding>
     */
    private function checkValidationDirectives(array $pools, array $runtime): array
    {
        $findings = [];
        $affected = [];

        foreach ($pools as $entry) {
            $pool = $entry['pool'];
            $rt = $runtime[$this->poolKey($entry)]['data']['runtime'] ?? null;
            if (!$this->opcacheActive($pool, $rt)) {
                continue; // no cache to protect; the finding would be noise
            }
            // Prefer the effective (runtime) value, fall back to the config.
            $perm = $rt !== null
                ? (bool) ($rt['directives']['opcache.validate_permission'] ?? false)
                : $pool->bool('opcache.validate_permission');
            if (!$perm) {
                $affected[] = $pool->name;
            }
        }

        if ($affected !== []) {
            $findings[] = new Finding(
                id: 'OPCACHE-NO-PERM-VALIDATION',
                severity: Severity::High,
                title: 'opcache.validate_permission is off',
                detail: sprintf(
                    'Pools %s run with opcache.validate_permission=0. On a cache hit OPcache serves the compiled '
                    . 'script without checking whether the requesting process may still read the source file. '
                    . 'Combined with any shared segment (or a shared/other-writable file cache) this lets one '
                    . 'tenant execute bytecode compiled from another tenant\'s file. Setting validate_root=1 '
                    . 'without validate_permission=1 does not close this: it only requires a common filesystem '
                    . 'root, which tenants on one host normally have.',
                    implode(', ', $affected)
                ),
                pools: $affected,
                evidence: $this->runtimeLines(array_values(array_filter(
                    $pools,
                    static fn (array $e): bool => in_array($e['pool']->name, $affected, true)
                )), $runtime),
                remediation: [
                    'Set php_admin_value[opcache.validate_permission]=1 and php_admin_value[opcache.validate_root]=1 for every pool.',
                    'This is defence in depth, not a substitute for giving each tenant its own master.',
                ],
            );
        }

        return $findings;
    }

    /**
     * @param list<array{config:string,pool:PoolDefinition}> $pools
     * @param array<string,array> $runtime
     * @return list<Finding>
     */
    private function checkApiRestriction(array $pools, array $runtime): array
    {
        $unrestricted = [];
        foreach ($pools as $entry) {
            $pool = $entry['pool'];
            $rt = $runtime[$this->poolKey($entry)]['data']['runtime'] ?? null;
            if (!$this->opcacheActive($pool, $rt)) {
                continue;
            }
            $restrict = $rt !== null
                ? (string) ($rt['directives']['opcache.restrict_api'] ?? '')
                : $pool->restrictApi();
            if ($restrict === '') {
                $unrestricted[] = $pool->name;
            }
        }

        if ($unrestricted === []) {
            return [];
        }

        return [new Finding(
            id: 'OPCACHE-API-UNRESTRICTED',
            severity: Severity::Medium,
            title: 'opcache.restrict_api is empty',
            detail: sprintf(
                'Pools %s leave opcache.restrict_api empty, so any PHP script they serve may call '
                . 'opcache_reset(). On a shared segment that clears the cache for every pool on the master — '
                . 'a tenant can force a fleet-wide cold start at will, and a compromised tenant can use it to '
                . 'mask a planted-cache condition. opcache_reset() is master-wide.',
                implode(', ', $unrestricted)
            ),
            pools: $unrestricted,
            evidence: array_map(
                static fn (string $p): string => $p . ': opcache.restrict_api = (empty)',
                $unrestricted
            ),
            remediation: [
                'Set php_admin_value[opcache.restrict_api] to a path prefix owned by the operator (e.g. /usr/share/opcache-admin) for every tenant pool.',
                'Put any reset/prewarm scripts under that prefix so only they can call the OPcache API.',
            ],
        )];
    }

    /**
     * @param list<array{config:string,pool:PoolDefinition}> $pools
     * @param array<string,array> $runtime
     * @return list<Finding>
     */
    private function checkFileCache(array $pools, array $runtime): array
    {
        $findings = [];
        $postureChecker = new HostDirectoryPosture();

        // 1. Any pool with a file cache configured: check writability posture
        //    from the host filesystem (open_basedir usually hides it from the
        //    pool, so the in-pool probe cannot be trusted for this).
        $postureFindings = [];
        $sharedDirs = [];
        foreach ($pools as $entry) {
            $pool = $entry['pool'];
            $rt = $runtime[$this->poolKey($entry)]['data']['runtime'] ?? null;
            $dir = $rt !== null
                ? (string) ($rt['directives']['opcache.file_cache'] ?? '')
                : $pool->fileCache();
            if ($dir === '' || !$this->opcacheActive($pool, $rt)) {
                continue;
            }
            $sharedDirs[$dir][] = $pool->name;

            $posture = $postureChecker->inspect($dir);
            if (!$posture['exists']) {
                continue;
            }
            $worldWritableAncestors = $posture['world_writable_ancestors'];
            // The directory itself is the first element of the ancestor chain;
            // dedupe to only ancestors strictly above it for the message.
            $ancestorsAbove = array_values(array_filter(
                $worldWritableAncestors,
                static fn (string $p): bool => rtrim($p, '/') !== rtrim($dir, '/')
            ));
            if ($posture['world_writable'] || $ancestorsAbove !== []) {
                $postureFindings[] = [
                    'pool' => $pool->name,
                    'dir' => $dir,
                    'posture' => $posture,
                    'chain' => $worldWritableAncestors,
                    'above' => $ancestorsAbove,
                ];
            }
        }

        foreach ($postureFindings as $pf) {
            $findings[] = new Finding(
                id: 'OPCACHE-FILE-CACHE-WRITABLE',
                severity: Severity::Critical,
                title: 'OPcache file cache directory is writable by other users',
                detail: sprintf(
                    'Pool %s uses file cache %s, which is writable by other users (mode %s); world-writable '
                    . 'path elements: %s. An attacker who can write there can pre-create the '
                    . 'system_id/<source-path> tree and drop a forged .php.bin. OPcache honours pre-existing '
                    . 'directories — a directory made 0777 by the attacker stays 0777 — so it writes 0600 '
                    . 'bins inside an attacker-controlled tree. A planted bin is validated only by comparing '
                    . 'the source mtime stored in the bin (which the attacker controls) to the source mtime; '
                    . 'source size and content are not checked. Under opcache.validate_timestamps=0 the '
                    . 'planted bin is accepted unconditionally.',
                    $pf['pool'],
                    $pf['dir'],
                    (string) ($pf['posture']['mode'] ?? ''),
                    implode(' -> ', $pf['chain'] ?: [$pf['dir']])
                ),
                pools: [$pf['pool']],
                evidence: array_merge(
                    [$this->evidenceLine('file_cache', $pf['dir'])],
                    [$this->evidenceLine('mode', (string) ($pf['posture']['mode'] ?? ''))],
                    array_map(
                        static fn (string $p): string => 'world-writable path element: ' . $p,
                        $pf['chain']
                    )
                ),
                remediation: [
                    'Move the file cache off any world-writable parent; make each tenant cache directory owned by the pool user with mode 0700.',
                    'Never place the file cache under /tmp, /var/tmp, or a shared upload/webroot directory.',
                ],
            );
        }

        // 2. A file cache directory shared by more than one pool.
        foreach ($sharedDirs as $dir => $names) {
            if (count($names) < 2) {
                continue;
            }
            $findings[] = new Finding(
                id: 'OPCACHE-FILE-CACHE-SHARED',
                severity: Severity::High,
                title: 'Multiple pools share one OPcache file cache directory',
                detail: sprintf(
                    'Pools %s use the same opcache.file_cache directory (%s). Bins in that directory are keyed '
                    . 'by source path, so pools hit each other\'s compiled files exactly as with a shared SHM '
                    . 'segment — and worse, a bin from the directory contains the original script\'s string '
                    . 'literals in clear text (verified: a db.php bin exposed host, user and password). '
                    . 'A tenant that can read the directory can recover other tenants\' secrets without '
                    . 'executing anything.',
                    implode(', ', $names),
                    $dir
                ),
                pools: $names,
                evidence: [$this->evidenceLine('shared file_cache', $dir)],
                remediation: [
                    'Give each tenant its own opcache.file_cache directory, mode 0700, owned by the pool user.',
                    'Treat the file cache as a trust boundary: it stores source literals.',
                ],
            );
        }

        // 3. File cache configured while validate_timestamps=0: planted bins
        //    are accepted with no mtime check at all.
        $noTimestamp = [];
        foreach ($pools as $entry) {
            $pool = $entry['pool'];
            $rt = $runtime[$this->poolKey($entry)]['data']['runtime'] ?? null;
            if (!$this->opcacheActive($pool, $rt)) {
                continue;
            }
            $dir = $rt !== null ? (string) ($rt['directives']['opcache.file_cache'] ?? '') : $pool->fileCache();
            $vt = $rt !== null
                ? (bool) ($rt['directives']['opcache.validate_timestamps'] ?? true)
                : $pool->bool('opcache.validate_timestamps');
            if ($dir !== '' && !$vt) {
                $noTimestamp[] = $pool->name;
            }
        }
        if ($noTimestamp !== []) {
            $findings[] = new Finding(
                id: 'OPCACHE-FILE-CACHE-NO-TIMESTAMP',
                severity: Severity::High,
                title: 'File cache is used with validate_timestamps=0',
                detail: sprintf(
                    'Pools %s use opcache.file_cache together with opcache.validate_timestamps=0, so a bin in the '
                    . 'file cache is trusted with no comparison at all against the source file. If the cache '
                    . 'directory is writable (or reachable) by another tenant, a planted bin executes '
                    . 'unconditionally. Even with validate_timestamps=1 the check is mtime-only and can be '
                    . 'satisfied by touching the source file to the stored mtime.',
                    implode(', ', $noTimestamp)
                ),
                pools: $noTimestamp,
                evidence: array_map(
                    static fn (string $p): string => $p . ': file_cache set + validate_timestamps=0',
                    $noTimestamp
                ),
                remediation: [
                    'If a file cache is needed, keep validate_timestamps=1 and make the cache directory tenant-private (0700).',
                    'The stronger fix is not to rely on file-cache validation at all: give each tenant its own master and keep the cache on a private path.',
                ],
            );
        }

        // 4. A file cache that is readable by other users (the literal-leak
        //    problem). Bins store script string literals in clear text.
        $readable = [];
        foreach ($pools as $entry) {
            $pool = $entry['pool'];
            $rt = $runtime[$this->poolKey($entry)]['data']['runtime'] ?? null;
            if (!$this->opcacheActive($pool, $rt)) {
                continue;
            }
            $dir = $rt !== null ? (string) ($rt['directives']['opcache.file_cache'] ?? '') : $pool->fileCache();
            if ($dir === '') {
                continue;
            }
            $posture = $postureChecker->inspect($dir);
            if (!$posture['exists']) {
                continue;
            }
            if ($posture['readable_by_other'] && !$posture['world_writable']) {
                $readable[] = $pool->name . ' (' . $dir . ', mode ' . $posture['mode'] . ')';
            }
        }
        if ($readable !== []) {
            $findings[] = new Finding(
                id: 'OPCACHE-FILE-CACHE-READABLE',
                severity: Severity::Medium,
                title: 'OPcache file cache directory is world-readable',
                detail: 'The following pools have a file cache directory readable by other users: '
                    . implode('; ', $readable)
                    . '. Bins contain script string literals in clear text, including credentials and API keys.',
                pools: array_map(static fn (string $s): string => explode(' ', $s)[0], $readable),
                evidence: $readable,
                remediation: ['chmod the file cache directory to 0700 and ensure it is owned by the pool user.'],
            );
        }

        return $findings;
    }

    /**
     * @param list<array{config:string,pool:PoolDefinition}> $pools
     * @param array<string,array> $runtime
     * @return list<Finding>
     */
    private function checkDeployStrategy(array $pools, array $runtime): array
    {
        $findings = [];
        $affected = [];
        $evidence = [];

        foreach ($pools as $entry) {
            $pool = $entry['pool'];
            $rt = $runtime[$this->poolKey($entry)]['data']['runtime'] ?? null;
            if (!$this->opcacheActive($pool, $rt)) {
                continue;
            }
            $vt = $rt !== null
                ? (bool) ($rt['directives']['opcache.validate_timestamps'] ?? true)
                : $pool->bool('opcache.validate_timestamps');

            if ($vt) {
                continue; // timestamps on: in-place edits are picked up (subject to revalidate_freq)
            }

            $realpathCacheSize = $this->readRealpathCacheSize($rt, $pool);
            $rp = $this->readRevalidatePath($rt, $pool);
            if ($this->isZeroSize($realpathCacheSize) && $rp) {
                continue; // both settings present: symlink flips are seen; deploy is fine
            }

            $affected[] = $pool->name;
            $evidence[] = sprintf(
                '%s: validate_timestamps=0, revalidate_path=%s, realpath_cache_size=%s',
                $pool->name,
                $rp ? '1' : '0',
                $realpathCacheSize
            );
        }

        if ($affected === []) {
            return [];
        }

        $findings[] = new Finding(
            id: 'DEPLOY-STALE-WITHOUT-REALPATH-BYPASS',
            severity: Severity::Medium,
            title: 'validate_timestamps=0 will not see a symlink release flip',
            detail: sprintf(
                'Pools %s run with opcache.validate_timestamps=0, the right choice for deterministic cache '
                . 'contents, but a deploy that flips a "current" symlink is not seen while PHP\'s realpath cache '
                . 'is enabled: two independent caches pin the old release across requests (the realpath cache '
                . 'resolves www/current, and OPcache\'s path index keys on it unless revalidate_path=1). '
                . 'The flip is only observed when BOTH opcache.revalidate_path=1 and realpath_cache_size=0 are '
                . 'set — verified across the full 8-combination matrix. Under validate_timestamps=0 an in-place '
                . 'edit to an already-loaded file is likewise never picked up.',
                implode(', ', $affected)
            ),
            pools: $affected,
            evidence: $evidence,
            remediation: [
                'For symlink deploys set BOTH php_admin_value[opcache.revalidate_path]=1 and php_admin_value[realpath_cache_size]=0; either alone is insufficient.',
                'Otherwise reload the master on every deploy and accept the one-time cold start (mitigate with opcache.preload).',
                'Do not rely on in-place edits under validate_timestamps=0.',
            ],
        );

        return $findings;
    }

    private function readRealpathCacheSize(?array $rt, PoolDefinition $pool): string
    {
        if ($rt !== null && isset($rt['directives']['realpath_cache_size'])) {
            return (string) $rt['directives']['realpath_cache_size'];
        }
        return $pool->realpathCacheSize();
    }

    private function readRevalidatePath(?array $rt, PoolDefinition $pool): bool
    {
        if ($rt !== null && isset($rt['directives']['opcache.revalidate_path'])) {
            return (bool) $rt['directives']['opcache.revalidate_path'];
        }
        return $pool->bool('opcache.revalidate_path');
    }

    private function isZeroSize(string $size): bool
    {
        $size = strtolower(trim($size));
        return in_array($size, ['0', '0k', '0m', '0g', ''], true);
    }

    private function evidenceLine(string $label, string $value): string
    {
        return $label . ' = ' . $value;
    }

    /**
     * Whether OPcache is actually on for this pool. Runtime data is
     * authoritative; without it we fall back to the config directive. A pool
     * with opcache.enable=0 has no cache, so cache-security findings do not
     * apply to it.
     */
    private function opcacheActive(PoolDefinition $pool, ?array $rt): bool
    {
        if ($rt !== null) {
            // Runtime data is authoritative when it carries the flag. If a
            // (possibly partial) payload omits it, fall back to the config
            // rather than silently suppressing findings.
            if (array_key_exists('opcache_enabled', $rt)) {
                return (bool) $rt['opcache_enabled'];
            }
            if (isset($rt['directives']['opcache.enable'])) {
                return (bool) $rt['directives']['opcache.enable'];
            }
        }
        return $pool->bool('opcache.enable');
    }

    /**
     * Whether an already-recorded shared-segment finding covers at least two of
     * these pools. The runtime finding is stronger than the structural one, so
     * whichever comes first wins and later duplicates are suppressed.
     *
     * @param list<Finding> $findings
     * @param list<string> $pools
     */
    private function alreadyReported(array $findings, array $pools): bool
    {
        foreach ($findings as $f) {
            if (!in_array($f->id, ['OPCACHE-SHARED-SEGMENT', 'OPCACHE-SHARED-MASTER-CONFIG', 'OPCACHE-SHARED-SEGMENT-STATIC'], true)) {
                continue;
            }
            if (count(array_intersect($f->pools, $pools)) >= 2) {
                return true;
            }
        }
        return false;
    }
}
