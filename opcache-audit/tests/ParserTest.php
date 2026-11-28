<?php

declare(strict_types=1);

namespace OpcacheAudit\Tests;

use OpcacheAudit\Fpm\FpmConfigParser;
use OpcacheAudit\Fpm\PoolDefinition;

require_once __DIR__ . '/TestCase.php';

final class ParserTest extends TestCase
{
    public function testParsesPoolsAndGlobal(): void
    {
        $cfg = (new FpmConfigParser())->parseString(<<<CONF
        [global]
        pid = /run/php-fpm.pid
        error_log = /var/log/php-fpm.log

        [shop_a]
        listen = /run/shop_a.sock
        user = shop_a
        php_admin_value[opcache.enable] = 1
        php_admin_value[opcache.validate_timestamps] = 0
        CONF);

        $this->assertSame('/run/php-fpm.pid', $cfg['global']['pid']);
        $this->assertSame(['shop_a'], array_keys($cfg['pools']));
        $this->assertSame('/run/shop_a.sock', $cfg['pools']['shop_a']['listen']);
        $this->assertSame('0', $cfg['pools']['shop_a']['php_admin_value[opcache.validate_timestamps]']);
    }

    public function testStripsInlineCommentsAndRespectsQuotes(): void
    {
        $cfg = (new FpmConfigParser())->parseString(<<<CONF
        [p]
        a = value ; trailing
        b = "quoted ; not a comment"
        c = 'single quoted'
        CONF);

        $this->assertSame('value', $cfg['pools']['p']['a']);
        $this->assertSame('quoted ; not a comment', $cfg['pools']['p']['b']);
        $this->assertSame('single quoted', $cfg['pools']['p']['c']);
    }

    public function testResolvesAdminValueOverValueOverDefault(): void
    {
        $cfg = (new FpmConfigParser())->parseString(<<<CONF
        [global]
        [p]
        php_value[opcache.validate_permission] = 1
        php_admin_value[opcache.validate_permission] = 0
        CONF);
        $pool = PoolDefinition::fromSection('p', $cfg['pools']['p'], $cfg['global']);
        $this->assertSame('0', $pool->directive('opcache.validate_permission'));
        $this->assertSame('admin', $pool->directiveSource('opcache.validate_permission'));
    }

    public function testDefaultsApplyWhenUnset(): void
    {
        $cfg = (new FpmConfigParser())->parseString("[p]\nlisten=/x.sock\n");
        $pool = PoolDefinition::fromSection('p', $cfg['pools']['p'], $cfg['global']);
        $this->assertSame('0', $pool->directive('opcache.validate_permission'));
        $this->assertSame('default', $pool->directiveSource('opcache.validate_permission'));
        $this->assertTrue($pool->bool('opcache.validate_timestamps'), 'validate_timestamps defaults to 1');
    }

    public function testOpenBasedirRoots(): void
    {
        $cfg = (new FpmConfigParser())->parseString(<<<CONF
        [p]
        php_admin_value[open_basedir] = /srv/a/:/srv/shared/
        CONF);
        $pool = PoolDefinition::fromSection('p', $cfg['pools']['p'], $cfg['global']);
        $this->assertSame(['/srv/a', '/srv/shared'], $pool->openBasedirRoots());
    }

    public function testListenParsing(): void
    {
        $cfg = (new FpmConfigParser())->parseString(<<<CONF
        [unix]
        listen = /run/php-fpm/www.sock
        [tcp]
        listen = 127.0.0.1:9100
        [v6]
        listen = [::1]:9101
        [port]
        listen = 9200
        CONF);
        $this->assertSame(['scheme' => 'unix', 'host' => '', 'port' => 0, 'path' => '/run/php-fpm/www.sock'], PoolDefinition::fromSection('unix', $cfg['pools']['unix'], [])->parseListen());
        $this->assertSame(['scheme' => 'tcp', 'host' => '127.0.0.1', 'port' => 9100, 'path' => ''], PoolDefinition::fromSection('tcp', $cfg['pools']['tcp'], [])->parseListen());
        $this->assertSame(['scheme' => 'tcp', 'host' => '::1', 'port' => 9101, 'path' => ''], PoolDefinition::fromSection('v6', $cfg['pools']['v6'], [])->parseListen());
        $this->assertSame(['scheme' => 'tcp', 'host' => '127.0.0.1', 'port' => 9200, 'path' => ''], PoolDefinition::fromSection('port', $cfg['pools']['port'], [])->parseListen());
    }

    public function testWarningsOnMalformedLines(): void
    {
        $cfg = (new FpmConfigParser())->parseString("[p]\nthis line has no equals\nlisten=/x\n");
        $this->assertTrue(count($cfg['warnings']) === 1, 'expected one warning');
        $this->assertContains('not a section or key=value', $cfg['warnings'][0]);
    }

    public function testTenantRootFallsBackToChdir(): void
    {
        $cfg = (new FpmConfigParser())->parseString("[p]\nchdir = /srv/tenant/www\n");
        $this->assertSame('/srv/tenant/www', PoolDefinition::fromSection('p', $cfg['pools']['p'], [])->tenantRoot());
    }
}
