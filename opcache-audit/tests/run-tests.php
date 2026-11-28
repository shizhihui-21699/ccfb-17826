#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Zero-dependency test runner.
 *
 *   php tests/run-tests.php            # unit tests only
 *   php tests/run-tests.php --e2e      # also start live php-fpm masters
 */

$baseDir = dirname(__DIR__);
spl_autoload_register(static function (string $class) use ($baseDir): void {
    $prefix = 'OpcacheAudit\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $relative = str_replace('\\', '/', substr($class, strlen($prefix)));
    $file = $baseDir . '/src/' . $relative . '.php';
    if (is_file($file)) {
        require $file;
    }
});

$e2e = in_array('--e2e', $argv, true);

$suites = [
    \OpcacheAudit\Tests\ParserTest::class,
    \OpcacheAudit\Tests\AuditLogicTest::class,
    \OpcacheAudit\Tests\MigratorTest::class,
];

$exit = 0;
foreach ($suites as $suiteClass) {
    require_once match ($suiteClass) {
        \OpcacheAudit\Tests\ParserTest::class => __DIR__ . '/ParserTest.php',
        \OpcacheAudit\Tests\AuditLogicTest::class => __DIR__ . '/AuditLogicTest.php',
        \OpcacheAudit\Tests\MigratorTest::class => __DIR__ . '/MigratorTest.php',
        default => throw new \RuntimeException('unknown suite'),
    };
    echo "== ", basename(str_replace('\\', '/', $suiteClass)), " ==\n";
    /** @var \OpcacheAudit\Tests\TestCase $suite */
    $suite = new $suiteClass();
    $code = $suite->run();
    echo "\n";
    $exit = max($exit, $code);
}

if ($e2e) {
    require_once __DIR__ . '/E2eTest.php';
    echo "== E2eTest ==\n";
    $suite = new \OpcacheAudit\Tests\E2eTest();
    $exit = max($exit, $suite->run());
}

exit($exit);
