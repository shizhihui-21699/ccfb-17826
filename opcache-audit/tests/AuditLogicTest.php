<?php

declare(strict_types=1);

namespace OpcacheAudit\Tests;

use OpcacheAudit\Audit\AuditResult;
use OpcacheAudit\Audit\Engine;
use OpcacheAudit\Audit\Severity;
use OpcacheAudit\Audit\Finding;
use OpcacheAudit\Fpm\FpmConfigParser;
use OpcacheAudit\Fpm\PoolDefinition;
use OpcacheAudit\Migrator\MigrationPlanner;

require_once __DIR__ . '/TestCase.php';

/**
 * Tests the audit logic against synthetic runtime data, without starting
 * php-fpm. This keeps the security assertions deterministic and fast; the
 * end-to-end tests exercise a live master separately.
 */
final class AuditLogicTest extends TestCase
{
    private function pool(string $name, array $raw): PoolDefinition
    {
        return PoolDefinition::fromSection($name, $raw, []);
    }

    private function resultWith(array $pools, array $runtime): AuditResult
    {
        return new AuditResult([], $pools, $runtime, []);
    }

    /** Build runtime entries the way Engine expects them (keyed config#pool). */
    private function rt(string $config, string $pool, array $runtimeData, ?array $inventory = null): array
    {
        return [
            'ok' => true,
            'error' => null,
            'data' => ['runtime' => $runtimeData],
            'inventory' => $inventory,
        ];
    }

    public function testSharedStartTimeIsCritical(): void
    {
        $pools = [
            ['config' => 'x.conf', 'pool' => $this->pool('a', ['listen' => '/a.sock', 'chdir' => '/srv/a'])],
            ['config' => 'x.conf', 'pool' => $this->pool('b', ['listen' => '/b.sock', 'chdir' => '/srv/b'])],
        ];
        $runtime = [
            'x.conf#a' => $this->rt('x.conf', 'a', ['pid' => 1, 'ppid' => 10, 'start_time' => 999, 'directives' => ['opcache.file_cache' => '']]),
            'x.conf#b' => $this->rt('x.conf', 'b', ['pid' => 2, 'ppid' => 10, 'start_time' => 999, 'directives' => ['opcache.file_cache' => '']]),
        ];
        $engine = new Engine(null);
        $ref = new \ReflectionMethod($engine, 'checkSharedSegment');
        $findings = $ref->invoke($engine, $pools, $runtime, ['x.conf' => ['global' => [], 'pools' => ['a' => [], 'b' => []], 'warnings' => []]]);

        $ids = array_map(static fn (Finding $f): string => $f->id, $findings);
        $this->assertContains('OPCACHE-SHARED-SEGMENT', implode(',', $ids));
        $this->assertSame(Severity::Critical, $findings[0]->severity);
    }

    public function testDifferentStartTimesNotFlagged(): void
    {
        $pools = [
            ['config' => 'x.conf', 'pool' => $this->pool('a', ['listen' => '/a.sock', 'chdir' => '/srv/a'])],
            ['config' => 'x.conf', 'pool' => $this->pool('b', ['listen' => '/b.sock', 'chdir' => '/srv/b'])],
        ];
        $runtime = [
            'x.conf#a' => $this->rt('x.conf', 'a', ['pid' => 1, 'ppid' => 10, 'start_time' => 111, 'directives' => ['opcache.file_cache' => '']]),
            'x.conf#b' => $this->rt('x.conf', 'b', ['pid' => 2, 'ppid' => 20, 'start_time' => 222, 'directives' => ['opcache.file_cache' => '']]),
        ];
        $engine = new Engine(null);
        $ref = new \ReflectionMethod($engine, 'checkSharedSegment');
        $findings = $ref->invoke($engine, $pools, $runtime, ['x.conf' => ['global' => [], 'pools' => ['a' => [], 'b' => []], 'warnings' => []]]);
        $ids = array_map(static fn (Finding $f): string => $f->id, $findings);
        $this->assertTrue(!in_array('OPCACHE-SHARED-SEGMENT', $ids, true), 'should not flag runtime sharing');
    }

    /**
     * Regression: two independent masters started in the same second report the
     * same start_time but are NOT sharing a segment. Only a matching parent PID
     * proves a shared segment; without it we must fall back to the structural
     * checks and not emit a false runtime finding.
     */
    public function testSameStartTimeDifferentMasterNotFlagged(): void
    {
        $pools = [
            ['config' => 'a.conf', 'pool' => $this->pool('a', ['listen' => '/a.sock', 'chdir' => '/srv/a'])],
            ['config' => 'b.conf', 'pool' => $this->pool('b', ['listen' => '/b.sock', 'chdir' => '/srv/b'])],
        ];
        $runtime = [
            'a.conf#a' => $this->rt('a.conf', 'a', ['pid' => 1, 'ppid' => 10, 'start_time' => 999, 'directives' => ['opcache.file_cache' => '']]),
            'b.conf#b' => $this->rt('b.conf', 'b', ['pid' => 2, 'ppid' => 20, 'start_time' => 999, 'directives' => ['opcache.file_cache' => '']]),
        ];
        $engine = new Engine(null);
        $ref = new \ReflectionMethod($engine, 'checkSharedSegment');
        $findings = $ref->invoke($engine, $pools, $runtime, [
            'a.conf' => ['global' => [], 'pools' => ['a' => []], 'warnings' => []],
            'b.conf' => ['global' => [], 'pools' => ['b' => []], 'warnings' => []],
        ]);
        $ids = array_map(static fn (Finding $f): string => $f->id, $findings);
        $this->assertTrue(!in_array('OPCACHE-SHARED-SEGMENT', $ids, true), 'identical start_time alone must not imply sharing');
    }

    public function testCrossTenantInventoryHit(): void
    {
        $pools = [
            ['config' => 'x.conf', 'pool' => $this->pool('a', ['listen' => '/a.sock', 'chdir' => '/srv/a'])],
            ['config' => 'x.conf', 'pool' => $this->pool('b', ['listen' => '/b.sock', 'chdir' => '/srv/b'])],
        ];
        $runtime = [
            'x.conf#a' => $this->rt('x.conf', 'a', [], ['shm_scripts' => ['/srv/a/index.php', '/srv/b/secret.php']]),
            'x.conf#b' => $this->rt('x.conf', 'b', [], ['shm_scripts' => ['/srv/b/index.php']]),
        ];
        $engine = new Engine(null);
        $ref = new \ReflectionMethod($engine, 'checkCrossTenantHits');
        $findings = $ref->invoke($engine, $pools, $runtime);
        $this->assertSame(1, count($findings));
        $this->assertSame('OPCACHE-CROSS-TENANT-HIT', $findings[0]->id);
        $this->assertContains('/srv/b/secret.php', implode("\n", $findings[0]->evidence));
    }

    public function testProbeArtifactNotCountedAsCrossTenantHit(): void
    {
        $pools = [
            ['config' => 'x.conf', 'pool' => $this->pool('a', ['listen' => '/a.sock', 'chdir' => '/srv/a'])],
            ['config' => 'x.conf', 'pool' => $this->pool('b', ['listen' => '/b.sock', 'chdir' => '/srv/b'])],
        ];
        $runtime = [
            'x.conf#a' => $this->rt('x.conf', 'a', [], ['shm_scripts' => ['/srv/a/index.php', '/srv/b/.opcache-audit/probe.php']]),
        ];
        $engine = new Engine(null);
        $ref = new \ReflectionMethod($engine, 'checkCrossTenantHits');
        $findings = $ref->invoke($engine, $pools, $runtime);
        $this->assertSame(0, count($findings));
    }

    public function testValidatePermissionOffFlagged(): void
    {
        $pools = [
            ['config' => 'x.conf', 'pool' => $this->pool('a', ['listen' => '/a.sock'])],
        ];
        $runtime = [
            'x.conf#a' => $this->rt('x.conf', 'a', ['directives' => ['opcache.validate_permission' => false, 'opcache.validate_root' => true]]),
        ];
        $engine = new Engine(null);
        $ref = new \ReflectionMethod($engine, 'checkValidationDirectives');
        $findings = $ref->invoke($engine, $pools, $runtime);
        $this->assertSame('OPCACHE-NO-PERM-VALIDATION', $findings[0]->id);
        $this->assertContains('validate_root=1 without validate_permission=1 does not close this', $findings[0]->detail);
    }

    public function testValidatePermissionOnNotFlagged(): void
    {
        $pools = [
            ['config' => 'x.conf', 'pool' => $this->pool('a', ['listen' => '/a.sock'])],
        ];
        $runtime = [
            'x.conf#a' => $this->rt('x.conf', 'a', ['directives' => ['opcache.validate_permission' => true, 'opcache.validate_root' => true]]),
        ];
        $engine = new Engine(null);
        $ref = new \ReflectionMethod($engine, 'checkValidationDirectives');
        $findings = $ref->invoke($engine, $pools, $runtime);
        $this->assertSame(0, count($findings));
    }

    public function testDeployFindingAggregatesPools(): void
    {
        $pools = [
            ['config' => 'x.conf', 'pool' => $this->pool('a', ['listen' => '/a.sock'])],
            ['config' => 'x.conf', 'pool' => $this->pool('b', ['listen' => '/b.sock'])],
        ];
        $runtime = [
            'x.conf#a' => $this->rt('x.conf', 'a', ['directives' => ['opcache.validate_timestamps' => false, 'opcache.revalidate_path' => false, 'realpath_cache_size' => '4096K']]),
            'x.conf#b' => $this->rt('x.conf', 'b', ['directives' => ['opcache.validate_timestamps' => false, 'opcache.revalidate_path' => false, 'realpath_cache_size' => '4096K']]),
        ];
        $engine = new Engine(null);
        $ref = new \ReflectionMethod($engine, 'checkDeployStrategy');
        $findings = $ref->invoke($engine, $pools, $runtime);
        $this->assertSame(1, count($findings), 'one aggregated finding, not one per pool');
        $this->assertSame(['a', 'b'], $findings[0]->pools);
    }

    /**
     * The load-bearing deploy rule: a symlink flip is only observed with BOTH
     * revalidate_path=1 and realpath_cache_size=0. Every other combination
     * (including realpath_cache_size=0 alone) must still be flagged.
     */
    public function testDeployRequiresBothSettings(): void
    {
        $pools = [['config' => 'x.conf', 'pool' => $this->pool('a', ['listen' => '/a.sock', 'chdir' => '/srv/a'])]];
        $engine = new Engine(null);
        $ref = new \ReflectionMethod($engine, 'checkDeployStrategy');

        $cases = [
            '0/0/4096K' => true,
            '0/1/4096K' => true,
            '0/0/0' => true,
            '0/1/0' => false,
        ];
        foreach ($cases as $trio => $shouldBeFlagged) {
            [$vt, $rp, $rpcs] = explode('/', $trio);
            $runtime = [
                'x.conf#a' => $this->rt('x.conf', 'a', ['directives' => [
                    'opcache.validate_timestamps' => (bool) $vt,
                    'opcache.revalidate_path' => (bool) $rp,
                    'realpath_cache_size' => $rpcs,
                ]]),
            ];
            $findings = $ref->invoke($engine, $pools, $runtime);
            $flagged = $findings !== [];
            $this->assertSame($shouldBeFlagged, $flagged, "vt={$vt} rp={$rp} rpcs={$rpcs}");
        }
    }
}
