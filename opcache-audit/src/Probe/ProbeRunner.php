<?php

declare(strict_types=1);

namespace OpcacheAudit\Probe;

use OpcacheAudit\Fastcgi\Client;
use OpcacheAudit\Fpm\PoolDefinition;

/**
 * Drives src/Probe/probe.php inside a live pool over FastCGI.
 *
 * Important subtlety: a probe must be executed by the *target* pool, but the
 * probe file itself must be readable under that pool's open_basedir/. To avoid
 * writing anything into tenant document roots, we ask the pool to run the probe
 * from the tool's own directory when the pool's open_basedir permits it; if it
 * does not, we fall back to a per-pool copy placed in an owner-only directory
 * under the pool's chdir, and report that we did so.
 */
final class ProbeRunner
{
    public function __construct(
        private readonly string $probeSourcePath,
        private readonly int $timeoutSeconds = 10,
    ) {
    }

    /**
     * @param array{checks:list<string>,paths:list<string>,file_cache_dir:string} $input
     * @return array{ok:bool,error:?string,data:?array,transport:?array,raw_stdout:string,raw_stderr:string}
     */
    public function run(PoolDefinition $pool, array $input): array
    {
        $listen = $pool->parseListen();
        if ($listen === null) {
            return ['ok' => false, 'error' => 'pool has no parseable listen address', 'data' => null, 'transport' => null, 'raw_stdout' => '', 'raw_stderr' => ''];
        }

        $client = new Client($listen['scheme'], $listen['host'], $listen['port'], $listen['path'], $this->timeoutSeconds);

        $scriptPath = $this->resolveProbePath($pool);
        $body = json_encode($input, JSON_UNESCAPED_SLASHES) ?: '{}';
        $params = [
            'SCRIPT_FILENAME' => $scriptPath,
            'REQUEST_METHOD' => 'POST',
            'SCRIPT_NAME' => '/' . basename($scriptPath),
            'REQUEST_URI' => '/' . basename($scriptPath),
            'QUERY_STRING' => '',
            'SERVER_PROTOCOL' => 'HTTP/1.1',
            'GATEWAY_INTERFACE' => 'CGI/1.1',
            'SERVER_SOFTWARE' => 'opcache-audit',
            'REMOTE_ADDR' => '127.0.0.1',
            'SERVER_NAME' => 'localhost',
            'SERVER_PORT' => '0',
            'DOCUMENT_ROOT' => dirname($scriptPath),
            'CONTENT_TYPE' => 'application/json',
            'CONTENT_LENGTH' => (string) strlen($body),
        ];

        try {
            $response = $client->request($params, $body);
        } catch (\Throwable $e) {
            return [
                'ok' => false,
                'error' => 'FastCGI transport error: ' . $e->getMessage(),
                'data' => null,
                'transport' => null,
                'raw_stdout' => '',
                'raw_stderr' => '',
            ];
        }

        $body = $this->stripHeaders($response['stdout']);
        $decoded = json_decode(trim($body), true);

        if (!is_array($decoded)) {
            $err = trim($response['stderr']);
            $hint = $err !== '' ? $err : $body;
            return [
                'ok' => false,
                'error' => 'probe did not return JSON (exit=' . $response['exit'] . '): ' . $this->snippet($hint),
                'data' => null,
                'transport' => $response,
                'raw_stdout' => $response['stdout'],
                'raw_stderr' => $response['stderr'],
            ];
        }

        return [
            'ok' => true,
            'error' => null,
            'data' => $decoded,
            'transport' => is_array($response) ? $response : null,
            'raw_stdout' => $response['stdout'],
            'raw_stderr' => $response['stderr'],
        ];
    }

    /**
     * Remove the per-pool probe copy we may have placed under a tenant root.
     * Called after the audit so we do not leave auditor artifacts in tenant space.
     */
    public function cleanup(PoolDefinition $pool): void
    {
        $base = $pool->chdir() ?? $pool->tenantRoot();
        if ($base === null) {
            return;
        }
        $dir = rtrim($base, '/') . '/.opcache-audit';
        if (!is_dir($dir)) {
            return;
        }
        $target = $dir . '/probe.php';
        if (is_file($target)) {
            @unlink($target);
        }
        // Only remove the directory if we created nothing else in it.
        $remaining = @scandir($dir);
        if (is_array($remaining) && count(array_diff($remaining, ['.', '..'])) === 0) {
            @rmdir($dir);
        }
    }

    /**
     * Choose where the probe file lives from the pool's point of view.
     * Prefer the tool's own copy (no writes into tenant space). If open_basedir
     * would reject it, fall back to a copy in an owner-only dir under chdir.
     */
    private function resolveProbePath(PoolDefinition $pool): string
    {
        $canonical = $this->probeSourcePath;
        if ($this->allowedByOpenBasedir($canonical, $pool->openBasedirRoots())) {
            return $canonical;
        }

        $base = $pool->chdir() ?? $pool->tenantRoot();
        if ($base === null) {
            return $canonical; // let it fail; the error will be reported
        }

        $dir = rtrim($base, '/') . '/.opcache-audit';
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            return $canonical;
        }
        @chmod($dir, 0700);
        $target = $dir . '/probe.php';
        if (!is_file($target) || @filemtime($target) < @filemtime($canonical)) {
            @copy($canonical, $target);
        }
        @chmod($target, 0600);
        return $target;
    }

    /** @param list<string> $roots */
    private function allowedByOpenBasedir(string $path, array $roots): bool
    {
        if ($roots === []) {
            return true; // no open_basedir restriction
        }
        $real = @realpath($path) ?: $path;
        foreach ($roots as $root) {
            $realRoot = @realpath($root) ?: $root;
            if ($real === $realRoot || str_starts_with($real, rtrim($realRoot, '/') . '/')) {
                return true;
            }
        }
        return false;
    }

    private function stripHeaders(string $response): string
    {
        $pos = strpos($response, "\r\n\r\n");
        if ($pos !== false) {
            return substr($response, $pos + 4);
        }
        $pos = strpos($response, "\n\n");
        if ($pos !== false) {
            return substr($response, $pos + 2);
        }
        return $response;
    }

    private function snippet(string $text): string
    {
        $text = preg_replace('/\s+/', ' ', trim($text)) ?? '';
        return strlen($text) > 300 ? substr($text, 0, 300) . '…' : $text;
    }
}
