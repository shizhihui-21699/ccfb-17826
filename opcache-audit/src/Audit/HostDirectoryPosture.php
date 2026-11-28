<?php

declare(strict_types=1);

namespace OpcacheAudit\Audit;

/**
 * Assesses a directory's permission posture from the *host* filesystem.
 *
 * This runs in the auditor process, not inside a pool: a pool's open_basedir
 * usually excludes the OPcache file-cache directory (it lives outside the
 * tenant docroot), so the in-pool probe cannot stat it and would report a false
 * "does not exist". The host has the operator's view, which is the right one
 * for questions like "is this directory writable by other tenants?".
 */
final class HostDirectoryPosture
{
    /**
     * @return array{
     *   path:string, exists:bool, is_dir:bool, mode:string, world_writable:bool,
     *   group_writable:bool, readable_by_other:bool, uid:int, gid:int,
     *   world_writable_ancestors:list<string>, group_writable_ancestors:list<string>
     * }
     */
    public function inspect(string $dir): array
    {
        $exists = $dir !== '' && @is_dir($dir);
        $target = $exists ? (@realpath($dir) ?: $dir) : $dir;

        $worldWritableAncestors = [];
        $groupWritableAncestors = [];
        $current = $target;
        while ($current !== '' && $current !== '.' && $current !== '/') {
            $stat = @stat($current);
            if ($stat === false) {
                break;
            }
            if (($stat['mode'] & 0o002) !== 0) {
                $worldWritableAncestors[] = $current;
            }
            if (($stat['mode'] & 0o020) !== 0) {
                $groupWritableAncestors[] = $current;
            }
            $parent = dirname($current);
            if ($parent === $current) {
                break;
            }
            $current = $parent;
        }

        $stat = $exists ? @stat($target) : false;
        $mode = $stat !== false ? ($stat['mode'] & 0o7777) : 0;

        return [
            'path' => $dir,
            'exists' => $exists,
            'is_dir' => $exists,
            'mode' => $stat !== false ? sprintf('%04o', $mode) : '',
            'world_writable' => $stat !== false && ($mode & 0o002) !== 0,
            'group_writable' => $stat !== false && ($mode & 0o020) !== 0,
            'readable_by_other' => $stat !== false && ($mode & 0o004) !== 0,
            'uid' => $stat !== false ? (int) $stat['uid'] : -1,
            'gid' => $stat !== false ? (int) $stat['gid'] : -1,
            'world_writable_ancestors' => $worldWritableAncestors,
            'group_writable_ancestors' => $groupWritableAncestors,
        ];
    }
}
