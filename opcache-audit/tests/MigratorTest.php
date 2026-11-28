<?php

declare(strict_types=1);

namespace OpcacheAudit\Tests;

use OpcacheAudit\Audit\AuditResult;
use OpcacheAudit\Audit\Finding;
use OpcacheAudit\Audit\Severity;
use OpcacheAudit\Migrator\MigrationPlanner;

require_once __DIR__ . '/TestCase.php';

final class MigratorTest extends TestCase
{
    private function resultWithPools(array $poolDefs): AuditResult
    {
        $pools = [];
        foreach ($poolDefs as $name => $pool) {
            $pools[] = ['config' => 'x.conf', 'pool' => $pool];
        }
        return new AuditResult([new Finding('X', Severity::Critical, 't', 'd')], $pools, [], []);
    }

    public function testPlanHasOneTenantPerPoolWithPrivatePaths(): void
    {
        $pools = [
            'shop_a' => \OpcacheAudit\Fpm\PoolDefinition::fromSection('shop_a', ['listen' => '/a.sock', 'user' => 'shop_a', 'chdir' => '/srv/shop_a'], []),
            'shop_b' => \OpcacheAudit\Fpm\PoolDefinition::fromSection('shop_b', ['listen' => '/b.sock', 'user' => 'shop_b', 'chdir' => '/srv/shop_b'], []),
        ];
        $plan = (new MigrationPlanner())->build($this->resultWithPools($pools));

        $this->assertSame(2, count($plan->tenants));
        $byName = [];
        foreach ($plan->tenants as $t) {
            $byName[$t->poolName] = $t;
        }
        $this->assertSame('/srv/shop_a/.opcache/file-cache', $byName['shop_a']->recommendedDirectives['opcache.file_cache']);
        $this->assertSame('/srv/shop_b/.opcache/file-cache', $byName['shop_b']->recommendedDirectives['opcache.file_cache']);
        $this->assertTrue(
            $byName['shop_a']->recommendedDirectives['opcache.file_cache'] !== $byName['shop_b']->recommendedDirectives['opcache.file_cache'],
            'file caches must differ per tenant'
        );
    }

    public function testRecommendedDirectivesEncodeTheVerifiedInvariants(): void
    {
        $pools = [
            'p' => \OpcacheAudit\Fpm\PoolDefinition::fromSection('p', ['listen' => '/p.sock', 'user' => 'p', 'chdir' => '/srv/p'], []),
        ];
        $plan = (new MigrationPlanner())->build($this->resultWithPools($pools));
        $d = $plan->tenants[0]->recommendedDirectives;

        $this->assertSame('1', $d['opcache.validate_permission']);
        $this->assertSame('1', $d['opcache.validate_root']);
        $this->assertSame('0', $d['opcache.validate_timestamps']);
        $this->assertSame('0', $d['realpath_cache_size'], 'symlink deploys must be observed');
        $this->assertContains('opcache-admin', $d['opcache.restrict_api']);
        $this->assertSame('1', $d['opcache.file_cache_consistency_checks']);
    }

    public function testPlanWarnsWhenUserUnset(): void
    {
        $pools = [
            'p' => \OpcacheAudit\Fpm\PoolDefinition::fromSection('p', ['listen' => '/p.sock', 'chdir' => '/srv/p'], []),
        ];
        $plan = (new MigrationPlanner())->build($this->resultWithPools($pools));
        $notes = implode("\n", $plan->tenants[0]->notes);
        $this->assertContains('No pool user is set', $notes);
    }

    public function testDeployRulesCoverInstantRollout(): void
    {
        $pools = [
            'p' => \OpcacheAudit\Fpm\PoolDefinition::fromSection('p', ['listen' => '/p.sock', 'chdir' => '/srv/p'], []),
        ];
        $plan = (new MigrationPlanner())->build($this->resultWithPools($pools));
        $rules = implode("\n", $plan->deployRules);
        $this->assertContains('realpath_cache_size=0', $rules);
        $this->assertContains('symlink', $rules);
        $this->assertContains('preload', $rules);
    }

    public function testGeneratedFilesAreWritten(): void
    {
        $pools = [
            'shop_a' => \OpcacheAudit\Fpm\PoolDefinition::fromSection('shop_a', ['listen' => '/a.sock', 'user' => 'shop_a', 'chdir' => '/srv/shop_a'], []),
        ];
        $plan = (new MigrationPlanner())->build($this->resultWithPools($pools));
        $dir = sys_get_temp_dir() . '/opcache-audit-test-' . getmypid();
        @mkdir($dir, 0700, true);
        $written = (new MigrationPlanner())->writeFiles($plan, $dir);
        $this->assertSame(3, count($written));
        $conf = file_get_contents($dir . '/shop_a.fpm.conf');
        $this->assertContains('php_admin_value[opcache.validate_permission] = 1', $conf);
        $this->assertContains('php_admin_value[opcache.file_cache] = /srv/shop_a/.opcache/file-cache', $conf);
        $ini = file_get_contents($dir . '/shop_a.php.ini');
        $this->assertContains('opcache.preload = ' . $dir . '/shop_a.preload.php', $ini);
        array_map('unlink', glob($dir . '/*'));
        @rmdir($dir);
    }
}
