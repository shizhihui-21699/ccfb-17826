<?php

declare(strict_types=1);

namespace OpcacheAudit\Tests;

use OpcacheAudit\Audit\Engine;
use OpcacheAudit\Audit\Severity;
use OpcacheAudit\Migrator\MigrationPlanner;
use OpcacheAudit\Probe\ProbeRunner;

require_once __DIR__ . '/TestCase.php';

/**
 * End-to-end tests that start real php-fpm masters.
 *
 * These are the tests that matter most: they assert that the tool's output
 * tracks what the OS and OPcache actually do, not what the configuration says
 * it should do. They are skipped unless php-fpm is available.
 */
final class E2eTest extends TestCase
{
    /** @var list<string> */
    private array $pids = [];
    /** @var list<string> */
    private array $dirs = [];

    private function phpFpm(): ?string
    {
        $path = trim((string) @shell_exec('command -v php-fpm'));
        return $path !== '' ? $path : null;
    }

    private function workDir(): string
    {
        $dir = sys_get_temp_dir() . '/opcache-audit-e2e-' . getmypid() . '-' . count($this->dirs);
        @mkdir($dir, 0700, true);
        $this->dirs[] = $dir;
        return $dir;
    }

    private function startMaster(string $dir, string $confPath): int
    {
        $phpFpm = $this->phpFpm();
        $cmd = sprintf('%s -y %s -R 2>/dev/null', escapeshellarg((string) $phpFpm), escapeshellarg($confPath));
        @shell_exec($cmd);
        // The pid file is written by fpm.
        $pidFile = $dir . '/php-fpm.pid';
        for ($i = 0; $i < 40; $i++) {
            usleep(50000);
            if (is_file($pidFile)) {
                $pid = (int) file_get_contents($pidFile);
                if ($pid > 0) {
                    $this->pids[] = (string) $pid;
                    return $pid;
                }
            }
        }
        return 0;
    }

    private function fpmConfig(string $dir, array $pools): string
    {
        $lines = [
            '[global]',
            'pid = ' . $dir . '/php-fpm.pid',
            'error_log = ' . $dir . '/fpm.log',
            'daemonize = yes',
            '',
        ];
        foreach ($pools as $name => $def) {
            $lines[] = '[' . $name . ']';
            $lines[] = 'listen = ' . $def['listen'];
            $lines[] = 'pm = static';
            $lines[] = 'pm.max_children = 1';
            $lines[] = 'chdir = ' . $def['chdir'];
            $lines[] = 'php_admin_value[opcache.enable] = 1';
            $lines[] = 'php_admin_value[opcache.file_update_protection] = 0';
            foreach ($def['extra'] ?? [] as $k => $v) {
                $lines[] = sprintf('php_admin_value[%s] = %s', $k, $v);
            }
            $lines[] = '';
        }
        $path = $dir . '/fpm.conf';
        file_put_contents($path, implode("\n", $lines));
        return $path;
    }

    public function testTwoPoolsOneMasterShareSegment(): void
    {
        if ($this->phpFpm() === null) {
            $this->assertTrue(true, 'php-fpm not available; skipped');
            return;
        }
        $dir = $this->workDir();
        @mkdir($dir . '/a', 0700, true);
        @mkdir($dir . '/b', 0700, true);
        file_put_contents($dir . '/a/index.php', '<?php echo "a";');
        file_put_contents($dir . '/b/index.php', '<?php echo "b";');
        $conf = $this->fpmConfig($dir, [
            'pa' => ['listen' => $dir . '/a.sock', 'chdir' => $dir . '/a'],
            'pb' => ['listen' => $dir . '/b.sock', 'chdir' => $dir . '/b'],
        ]);
        $pid = $this->startMaster($dir, $conf);
        $this->assertTrue($pid > 0, 'master did not start');

        $engine = new Engine(new ProbeRunner(dirname(__DIR__) . '/src/Probe/probe.php'));
        $result = $engine->audit([$conf], true);

        $ids = array_map(static fn ($f): string => $f->id, $result->findings);
        $this->assertContains('OPCACHE-SHARED-SEGMENT', implode(',', $ids), 'runtime start_time must reveal sharing');
    }

    public function testTwoMastersAreIsolated(): void
    {
        if ($this->phpFpm() === null) {
            $this->assertTrue(true, 'php-fpm not available; skipped');
            return;
        }
        $dirA = $this->workDir();
        $dirB = $this->workDir();
        @mkdir($dirA . '/www', 0700, true);
        @mkdir($dirB . '/www', 0700, true);
        file_put_contents($dirA . '/www/index.php', '<?php echo "a";');
        file_put_contents($dirB . '/www/index.php', '<?php echo "b";');
        $confA = $this->fpmConfig($dirA, ['pa' => ['listen' => $dirA . '/a.sock', 'chdir' => $dirA . '/www']]);
        $confB = $this->fpmConfig($dirB, ['pb' => ['listen' => $dirB . '/b.sock', 'chdir' => $dirB . '/www']]);
        $this->assertTrue($this->startMaster($dirA, $confA) > 0, 'master A did not start');
        $this->assertTrue($this->startMaster($dirB, $confB) > 0, 'master B did not start');

        $engine = new Engine(new ProbeRunner(dirname(__DIR__) . '/src/Probe/probe.php'));
        $result = $engine->audit([$confA, $confB], true);

        $ids = array_map(static fn ($f): string => $f->id, $result->findings);
        $this->assertTrue(
            !in_array('OPCACHE-SHARED-SEGMENT', $ids, true) && !in_array('OPCACHE-SHARED-MASTER-CONFIG', $ids, true),
            'separate masters must not be reported as sharing a segment'
        );
    }

    public function testGeneratedPlanIsolatesEachTenant(): void
    {
        // Build a plan and assert every tenant gets a distinct file cache and
        // validate_permission=1 — the two properties that make cross-tenant
        // hits impossible even if an operator mis-wires the masters.
        $cfg = (new \OpcacheAudit\Fpm\FpmConfigParser())->parseFile(dirname(__DIR__) . '/tests/fixtures/vulnerable.conf');
        $pools = [];
        foreach ($cfg['pools'] as $name => $section) {
            $pools[] = ['config' => 'vulnerable.conf', 'pool' => \OpcacheAudit\Fpm\PoolDefinition::fromSection($name, $section, $cfg['global'])];
        }
        $result = new \OpcacheAudit\Audit\AuditResult([], $pools, [], []);
        $plan = (new MigrationPlanner())->build($result);

        $caches = [];
        foreach ($plan->tenants as $t) {
            $caches[] = $t->recommendedDirectives['opcache.file_cache'];
            $this->assertSame('1', $t->recommendedDirectives['opcache.validate_permission']);
            $this->assertSame('1', $t->recommendedDirectives['opcache.revalidate_path']);
            $this->assertSame('0', $t->recommendedDirectives['realpath_cache_size']);
        }
        $this->assertSame(count($caches), count(array_unique($caches)), 'every tenant must get a private file cache');
    }

    /**
     * The deploy guarantee: with the planner's recommended settings
     * (validate_timestamps=0, revalidate_path=1, realpath_cache_size=0), a
     * symlink flip is served on the very next request with no reload.
     */
    public function testRecommendedSettingsServeSymlinkFlipImmediately(): void
    {
        if ($this->phpFpm() === null) {
            $this->assertTrue(true, 'php-fpm not available; skipped');
            return;
        }
        $dir = $this->workDir();
        @mkdir($dir . '/www', 0700, true);
        @mkdir($dir . '/rel/r1', 0700, true);
        @mkdir($dir . '/rel/r2', 0700, true);
        file_put_contents($dir . '/rel/r1/app.php', '<?php echo "R1";');
        file_put_contents($dir . '/rel/r2/app.php', '<?php echo "R2";');
        symlink($dir . '/rel/r1', $dir . '/www/current');

        $conf = $this->fpmConfig($dir, [
            'tenant' => [
                'listen' => $dir . '/p.sock',
                'chdir' => $dir . '/www',
                'extra' => [
                    'opcache.validate_timestamps' => '0',
                    'opcache.validate_permission' => '1',
                    'opcache.validate_root' => '1',
                    'opcache.revalidate_path' => '1',
                    'realpath_cache_size' => '0',
                ],
            ],
        ]);
        $this->assertTrue($this->startMaster($dir, $conf) > 0, 'master did not start');

        $client = new \OpcacheAudit\Fastcgi\Client('unix', '', 0, $dir . '/p.sock', 5);
        $fetch = function () use ($client, $dir): string {
            $r = $client->request([
                'SCRIPT_FILENAME' => $dir . '/www/current/app.php',
                'REQUEST_METHOD' => 'GET', 'SCRIPT_NAME' => '/app.php', 'REQUEST_URI' => '/app.php',
                'QUERY_STRING' => '', 'SERVER_PROTOCOL' => 'HTTP/1.1', 'GATEWAY_INTERFACE' => 'CGI/1.1',
                'SERVER_SOFTWARE' => 'test', 'REMOTE_ADDR' => '127.0.0.1', 'SERVER_NAME' => 'localhost',
                'SERVER_PORT' => '0', 'DOCUMENT_ROOT' => $dir . '/www',
            ]);
            return trim((string) preg_replace('/^.*?\r\n\r\n/s', '', $r['stdout']));
        };

        $this->assertSame('R1', $fetch(), 'first release should be served');
        @unlink($dir . '/www/current');
        symlink($dir . '/rel/r2', $dir . '/www/current');
        $this->assertSame('R2', $fetch(), 'symlink flip must be observed on the next request');
    }

    public function __destruct()
    {
        foreach ($this->pids as $pid) {
            @shell_exec('kill ' . escapeshellarg($pid) . ' 2>/dev/null');
        }
        foreach ($this->dirs as $dir) {
            @shell_exec('rm -rf ' . escapeshellarg($dir) . ' ' . escapeshellarg($dir . '-a') . ' ' . escapeshellarg($dir . '-b'));
        }
    }
}
