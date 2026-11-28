<?php

declare(strict_types=1);

namespace OpcacheAudit\Fpm;

/**
 * A normalized view of one php-fpm pool, with the OPcache directives that
 * matter for tenant isolation resolved to the value the pool would actually use.
 *
 * Resolution order for a key K:
 *   1. php_admin_value[K] / php_admin_flag[K] in the pool section
 *   2. php_value[K] / php_flag[K] in the pool section
 *   3. the hard-coded PHP default for that directive
 *
 * We intentionally do not read the global php.ini: the audit tool may run on a
 * different build/config than the FPM master, and silently mixing the two would
 * make findings look more certain than they are. Where the global ini matters
 * (notably opcache.preload), the runtime probe reports the effective value.
 */
final class PoolDefinition
{
    /**
     * Directives whose per-pool value we resolve. Defaults are PHP 8.5 defaults.
     *
     * @var array<string,string|int>
     */
    public const DIRECTIVE_DEFAULTS = [
        'opcache.enable' => '1',
        'opcache.memory_consumption' => '128',
        'opcache.interned_strings_buffer' => '8',
        'opcache.max_accelerated_files' => '10000',
        'opcache.validate_timestamps' => '1',
        'opcache.revalidate_freq' => '2',
        'opcache.revalidate_path' => '0',
        'opcache.validate_permission' => '0',
        'opcache.validate_root' => '0',
        'opcache.file_cache' => '',
        'opcache.file_cache_only' => '0',
        'opcache.file_cache_read_only' => '0',
        'opcache.file_cache_consistency_checks' => '1',
        'opcache.file_update_protection' => '2',
        'opcache.restrict_api' => '',
        'opcache.preload' => '',
    ];

    /**
     * @param array<string,string> $raw          the raw [pool] section
     * @param array<string,string> $global       the [global] section
     * @param array<string,string> $directives   resolved opcache directives
     * @param array<string,string> $sources      directive => 'admin'|'value'|'default'
     */
    public function __construct(
        public readonly string $name,
        public readonly array $raw,
        public readonly array $global,
        public readonly array $directives,
        public readonly array $sources,
    ) {
    }

    public static function fromSection(string $name, array $section, array $global): self
    {
        $directives = [];
        $sources = [];
        foreach (self::DIRECTIVE_DEFAULTS as $key => $default) {
            [$value, $source] = self::resolve($key, $section, $default);
            $directives[$key] = $value;
            $sources[$key] = $source;
        }

        return new self($name, $section, $global, $directives, $sources);
    }

    /**
     * @return array{0:string,1:string} [value, source]
     */
    private static function resolve(string $key, array $section, string $default): array
    {
        foreach (["php_admin_value[{$key}]", "php_admin_flag[{$key}]"] as $k) {
            if (array_key_exists($k, $section)) {
                return [(string) $section[$k], 'admin'];
            }
        }
        foreach (["php_value[{$key}]", "php_flag[{$key}]"] as $k) {
            if (array_key_exists($k, $section)) {
                return [(string) $section[$k], 'value'];
            }
        }
        return [$default, 'default'];
    }

    public function directive(string $key): string
    {
        return $this->directives[$key] ?? '';
    }

    public function directiveSource(string $key): string
    {
        return $this->sources[$key] ?? 'default';
    }

    public function bool(string $key): bool
    {
        $v = strtolower(trim($this->directive($key)));
        return !in_array($v, ['', '0', 'off', 'false', 'no'], true);
    }

    public function fileCache(): string
    {
        return trim($this->directive('opcache.file_cache'));
    }

    public function restrictApi(): string
    {
        return trim($this->directive('opcache.restrict_api'));
    }

    public function listen(): string
    {
        return trim((string) ($this->raw['listen'] ?? ''));
    }

    /** @return array{scheme:string,host:string,port:int,path:string}|null */
    public function parseListen(): ?array
    {
        $listen = $this->listen();
        if ($listen === '') {
            return null;
        }
        // Trim trailing options such as "listen = /path.sock"
        // (php-fpm allows a bare value only; options live on separate lines).
        if (str_starts_with($listen, '/') || str_starts_with($listen, '.')) {
            return ['scheme' => 'unix', 'host' => '', 'port' => 0, 'path' => $listen];
        }
        if (preg_match('/^\[([0-9a-fA-F:]+)\]:(\d+)$/', $listen, $m)) {
            return ['scheme' => 'tcp', 'host' => $m[1], 'port' => (int) $m[2], 'path' => ''];
        }
        if (preg_match('/^(.+):(\d+)$/', $listen, $m)) {
            return ['scheme' => 'tcp', 'host' => $m[1], 'port' => (int) $m[2], 'path' => ''];
        }
        // A bare port means all interfaces.
        if (ctype_digit($listen)) {
            return ['scheme' => 'tcp', 'host' => '127.0.0.1', 'port' => (int) $listen, 'path' => ''];
        }
        return null;
    }

    public function user(): string
    {
        return trim((string) ($this->raw['user'] ?? $this->global['user'] ?? ''));
    }

    public function group(): string
    {
        return trim((string) ($this->raw['group'] ?? $this->global['group'] ?? ''));
    }

    public function chdir(): ?string
    {
        $c = trim((string) ($this->raw['chdir'] ?? ''));
        return $c === '' ? null : $c;
    }

    public function openBasedir(): string
    {
        $raw = $this->raw;
        foreach (['php_admin_value[open_basedir]', 'php_value[open_basedir]'] as $k) {
            if (isset($raw[$k])) {
                return trim((string) $raw[$k]);
            }
        }
        return '';
    }

    /** @return list<string> the individual open_basedir roots */
    public function openBasedirRoots(): array
    {
        $v = $this->openBasedir();
        if ($v === '') {
            return [];
        }
        $roots = array_map(static fn (string $p): string => rtrim(trim($p), '/'), explode(':', $v));
        return array_values(array_filter($roots, static fn (string $p): bool => $p !== ''));
    }

    /**
     * Best-effort "this tenant's code lives here" root used for cross-tenant
     * checks. Priority: open_basedir (single root) → chdir → docroot.
     */
    public function tenantRoot(): ?string
    {
        $roots = $this->openBasedirRoots();
        if (count($roots) === 1) {
            return $roots[0];
        }
        if ($roots !== []) {
            // Multiple roots: the narrowest common ancestor is not reliably the
            // tenant root, so fall back to chdir if we have one.
            $chdir = $this->chdir();
            if ($chdir !== null) {
                return rtrim($chdir, '/');
            }
            return null;
        }
        $chdir = $this->chdir();
        if ($chdir !== null) {
            return rtrim($chdir, '/');
        }
        $docroot = trim((string) ($this->raw['php_admin_value[document_root]'] ?? ''));
        return $docroot === '' ? null : rtrim($docroot, '/');
    }

    public function realpathCacheSize(): string
    {
        foreach (['php_admin_value[realpath_cache_size]', 'php_value[realpath_cache_size]'] as $k) {
            if (isset($this->raw[$k])) {
                return trim((string) $this->raw[$k]);
            }
        }
        return '4096K';
    }
}
