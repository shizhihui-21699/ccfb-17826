<?php

declare(strict_types=1);

namespace OpcacheAudit\Fpm;

/**
 * Enumerates running php-fpm masters and their pools from the process table.
 *
 * This is the structural half of the audit and needs no code execution: OPcache's
 * shared segment is created by the master *before* it forks, so every pool whose
 * worker has the same master PID necessarily shares one segment. Two pools under
 * one master share SHM no matter what their per-pool opcache.* directives say;
 * two pools under different masters never do.
 *
 * (Verified locally: pools under one master report an identical
 * opcache_statistics.start_time and see each other's scripts; separate masters
 * do not. See docs/verified-behaviour.md §1.)
 */
final class ProcessTree
{
    /**
     * @return list<array{pid:int, ppid:int, user:string, config:?string, pools:list<string>}>
     */
    public function masters(): array
    {
        $rows = $this->psRows();
        if ($rows === []) {
            return [];
        }

        $byPid = [];
        foreach ($rows as $row) {
            $byPid[$row['pid']] = $row;
        }

        $masters = [];
        foreach ($rows as $row) {
            if (preg_match('/php-fpm:\s+master process(?:\s+\(([^)]*)\))?/', $row['args'], $m)) {
                $masters[$row['pid']] = [
                    'pid' => $row['pid'],
                    'ppid' => $row['ppid'],
                    'user' => $row['user'],
                    'config' => $m[1] !== '' ? $m[1] : null,
                    'pools' => [],
                ];
            }
        }

        foreach ($rows as $row) {
            if (!preg_match('/php-fpm:\s+pool\s+(\S+)/', $row['args'], $m)) {
                continue;
            }
            $poolName = $m[1];
            // Walk up the ppid chain to the nearest known master.
            $cursor = $row['ppid'];
            $seen = 0;
            while ($cursor !== 0 && $cursor !== 1 && $seen < 8) {
                if (isset($masters[$cursor])) {
                    $masters[$cursor]['pools'][] = $poolName;
                    break;
                }
                $cursor = $byPid[$cursor]['ppid'] ?? 0;
                $seen++;
            }
        }

        foreach ($masters as &$master) {
            $master['pools'] = array_values(array_unique($master['pools']));
        }
        unset($master);

        ksort($masters);
        return array_values($masters);
    }

    /**
     * If two pools with the same name exist under different masters, the name
     * alone is ambiguous; this map lets the auditor distinguish them by PID.
     *
     * @return array<string,list<int>> pool name => list of master PIDs
     */
    public function masterPidsByPoolName(): array
    {
        $map = [];
        foreach ($this->masters() as $master) {
            foreach ($master['pools'] as $pool) {
                $map[$pool][] = $master['pid'];
            }
        }
        return $map;
    }

    /**
     * @return list<array{pid:int, ppid:int, user:string, args:string}>
     */
    private function psRows(): array
    {
        $cmd = PHP_OS_FAMILY === 'Darwin'
            ? 'ps -eo pid=,ppid=,user=,args='
            : 'ps -eo pid=,ppid=,user=,args=';
        $output = @shell_exec($cmd);
        if ($output === null || $output === '') {
            return [];
        }

        $rows = [];
        foreach (preg_split('/\R/', trim($output)) ?: [] as $line) {
            if ($line === '' || !preg_match('/^\s*(\d+)\s+(\d+)\s+(\S+)\s+(.*)$/', $line, $m)) {
                continue;
            }
            $rows[] = [
                'pid' => (int) $m[1],
                'ppid' => (int) $m[2],
                'user' => $m[3],
                'args' => $m[4],
            ];
        }
        return $rows;
    }
}
