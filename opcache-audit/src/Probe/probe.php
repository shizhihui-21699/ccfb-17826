<?php

/**
 * OPcache audit probe — executes inside one php-fpm pool.
 *
 * This file is NOT autoloaded and has no dependencies: it is copied/streamed to
 * each pool and executed by that pool's own workers, so it sees exactly the
 * OPcache configuration and segment that real tenant traffic sees.
 *
 * It inputs its request as JSON on stdin and writes a JSON report to stdout.
 * It never calls opcache_reset() or otherwise mutates state unless explicitly
 * asked to for the "shared segment ledger" check.
 */

declare(strict_types=1);

const PROBE_VERSION = 1;

function probe_read_input(): array
{
    // STDIN is not defined under FPM (it is a CLI-only constant); read the
    // request body through the CGI stream instead.
    $raw = @file_get_contents('php://input');
    if ($raw === false || trim($raw) === '') {
        return [];
    }
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : [];
}

/**
 * @param list<string> $paths
 * @return array<string,array{in_shm:bool,in_file_cache:?bool,shm_scripts:list<string>}>
 */
function probe_script_inventory(array $paths): array
{
    $inShm = [];
    if (function_exists('opcache_is_script_cached')) {
        foreach ($paths as $p) {
            $inShm[$p] = @opcache_is_script_cached($p) === true;
        }
    }

    $inFileCache = [];
    $hasFileCacheFn = function_exists('opcache_is_script_cached_in_file_cache');
    foreach ($paths as $p) {
        $inFileCache[$p] = $hasFileCacheFn ? (@opcache_is_script_cached_in_file_cache($p) === true) : null;
    }

    // A full listing is needed to detect cross-tenant paths the caller did not
    // guess. This can be large, so it is only gathered when asked.
    $shmScripts = [];
    if (function_exists('opcache_get_status')) {
        $status = @opcache_get_status(true);
        if (is_array($status) && isset($status['scripts']) && is_array($status['scripts'])) {
            $shmScripts = array_keys($status['scripts']);
        }
    }

    $out = [];
    foreach ($paths as $p) {
        $out[$p] = [
            'in_shm' => $inShm[$p] ?? false,
            'in_file_cache' => $inFileCache[$p] ?? null,
        ];
    }
    // Attach the full listing once (caller moves it out).
    $out['__shm_scripts__'] = $shmScripts;
    return $out;
}

function probe_runtime_snapshot(): array
{
    $status = @opcache_get_status(false);
    $configuration = function_exists('opcache_get_configuration') ? @opcache_get_configuration() : false;
    $directives = is_array($configuration) && isset($configuration['directives'])
        ? $configuration['directives']
        : [];

    $snapshot = [
        'pid' => getmypid(),
        'ppid' => function_exists('posix_getppid') ? posix_getppid() : null,
        'euid' => function_exists('posix_geteuid') ? posix_geteuid() : null,
        'user' => null,
        'php_version' => PHP_VERSION,
        'opcache_enabled' => is_array($status) ? ($status['opcache_enabled'] ?? false) : false,
        'start_time' => is_array($status) ? ($status['opcache_statistics']['start_time'] ?? null) : null,
        'num_cached_scripts' => is_array($status) ? ($status['opcache_statistics']['num_cached_scripts'] ?? null) : null,
        'file_cache_dir' => is_array($status) ? ($status['file_cache'] ?? null) : null,
        'memory' => is_array($status) ? ($status['memory_usage'] ?? null) : null,
        'directives' => [],
        'restrict_api' => null,
        'reset_gated' => null,
    ];

    if (function_exists('posix_getpwuid') && function_exists('posix_geteuid')) {
        $pw = posix_getpwuid(posix_geteuid());
        $snapshot['user'] = $pw['name'] ?? null;
    }

    foreach ([
        'opcache.enable', 'opcache.file_cache', 'opcache.file_cache_only',
        'opcache.file_cache_read_only', 'opcache.validate_timestamps',
        'opcache.revalidate_freq', 'opcache.revalidate_path',
        'opcache.validate_permission', 'opcache.validate_root',
        'opcache.file_update_protection', 'opcache.restrict_api',
        'opcache.memory_consumption', 'opcache.max_accelerated_files',
        'opcache.preload', 'opcache.file_cache_consistency_checks',
    ] as $key) {
        if (array_key_exists($key, $directives)) {
            $snapshot['directives'][$key] = $directives[$key];
        }
    }

    // realpath_cache_size is a core PHP directive, not an OPcache one, so it is
    // absent from opcache_get_configuration(). It is load-bearing for symlink
    // deploys under validate_timestamps=0, so read it explicitly.
    $realpathCacheSize = @ini_get('realpath_cache_size');
    if ($realpathCacheSize !== false) {
        $snapshot['directives']['realpath_cache_size'] = $realpathCacheSize;
    }

    $snapshot['restrict_api'] = (string) ($snapshot['directives']['opcache.restrict_api'] ?? '');

    // Would a tenant script be allowed to reset the shared segment? We do not
    // call reset(); we report whether the API is restricted for this script.
    $snapshot['reset_gated'] = $snapshot['restrict_api'] !== '' && !probe_under_prefix(__FILE__, $snapshot['restrict_api']);

    return $snapshot;
}

function probe_under_prefix(string $path, string $prefix): bool
{
    $realPath = @realpath($path) ?: $path;
    $realPrefix = @realpath($prefix) ?: $prefix;
    return str_starts_with($realPath, $realPrefix);
}

/**
 * Report the permission posture of a directory and its ancestors up to the
 * filesystem root, plus whether "other" can write.
 *
 * @return array{path:string,exists:bool,is_dir:bool,world_writable:bool,group_writable:bool,owner:string,group:string,mode:string,writable_by_other_chain:list<string>}
 */
function probe_dir_posture(string $dir): array
{
    $exists = @is_dir($dir);
    $chain = [];
    $worldWritableChain = [];
    $current = $exists ? (@realpath($dir) ?: $dir) : $dir;
    while ($current !== '' && $current !== '/') {
        $stat = @stat($current);
        if ($stat === false) {
            break;
        }
        $mode = $stat['mode'];
        // 0o002 = world-writable, 0o020 = group-writable
        if (($mode & 0o002) !== 0) {
            $worldWritableChain[] = $current;
        }
        $chain[] = $current;
        $parent = dirname($current);
        if ($parent === $current) {
            break;
        }
        $current = $parent;
    }

    $stat = $exists ? @stat($dir) : false;
    return [
        'path' => $dir,
        'exists' => $exists,
        'is_dir' => $exists,
        'world_writable' => $stat !== false && (($stat['mode'] & 0o002) !== 0),
        'group_writable' => $stat !== false && (($stat['mode'] & 0o020) !== 0),
        'owner' => (string) ($stat['uid'] ?? ''),
        'group' => (string) ($stat['gid'] ?? ''),
        'mode' => $stat !== false ? sprintf('%04o', $stat['mode'] & 0o7777) : '',
        // If any ancestor is world-writable, a non-owner tenant can create the
        // full system_id/<path> tree inside the cache directory even if the
        // cache dir itself is 0700.
        'world_writable_ancestors' => $worldWritableChain,
    ];
}

function main(): int
{
    $input = probe_read_input();
    $checks = $input['checks'] ?? [];
    $paths = array_values(array_filter(
        array_map('strval', (array) ($input['paths'] ?? [])),
        static fn (string $p): bool => $p !== ''
    ));
    $fileCacheDir = (string) ($input['file_cache_dir'] ?? '');

    $out = ['probe_version' => PROBE_VERSION];

    if (in_array('runtime', $checks, true) || $checks === []) {
        $out['runtime'] = probe_runtime_snapshot();
    }

    if (in_array('inventory', $checks, true)) {
        $inventory = probe_script_inventory($paths);
        $out['shm_scripts'] = $inventory['__shm_scripts__'] ?? [];
        unset($inventory['__shm_scripts__']);
        $out['paths'] = $inventory;
    }

    if (in_array('file_cache_dir', $checks, true)) {
        $dir = $fileCacheDir !== '' ? $fileCacheDir : (string) (($out['runtime']['file_cache_dir'] ?? ''));
        $out['file_cache_dir'] = $dir !== '' ? probe_dir_posture($dir) : null;
    }

    // Anything written to stdout before this point would corrupt the JSON.
    echo json_encode($out, JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR);
    return 0;
}

exit(main());
