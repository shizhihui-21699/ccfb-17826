<?php

declare(strict_types=1);

namespace OpcacheAudit\Fpm;

/**
 * Parser for php-fpm.conf pool definitions.
 *
 * php-fpm's ini grammar inside a [pool] section is not exactly php.ini's:
 *  - values may be quoted or bare, with trailing comments
 *  - keys may be php_admin_value[x] / php_admin_flag[x] / php_value[x] / php_flag[x]
 *  - keys have no inherent uniqueness (a later duplicate overrides)
 *
 * We keep it deliberately conservative: parse what is unambiguous, preserve the
 * raw text for everything, and record parse warnings rather than silently
 * dropping lines. Auditing a security boundary is the wrong place to guess.
 */
final class FpmConfigParser
{
    /**
     * @return array{global: array<string,string>, pools: array<string, array<string,string>>, source: string, warnings: list<string>}
     */
    public function parseFile(string $path): array
    {
        $src = @file_get_contents($path);
        if ($src === false) {
            throw new \RuntimeException("Cannot read php-fpm config: {$path}");
        }
        $out = $this->parseString($src);
        $out['source'] = $path;
        return $out;
    }

    /**
     * @return array{global: array<string,string>, pools: array<string, array<string,string>>, warnings: list<string>}
     */
    public function parseString(string $src): array
    {
        $global = [];
        $pools = [];
        $warnings = [];
        $current = null; // null => global

        $lines = preg_split('/\R/', $src) ?: [];
        foreach ($lines as $i => $rawLine) {
            $lineNo = $i + 1;
            $line = trim($rawLine);
            if ($line === '' || $line[0] === ';' || $line[0] === '#') {
                continue;
            }
            if (preg_match('/^\[(.+)\]$/', $line, $m)) {
                $name = trim($m[1]);
                if ($name === '') {
                    $warnings[] = "line {$lineNo}: empty section name";
                    continue;
                }
                // php-fpm reserves [global]; its keys are not a pool.
                if (strcasecmp($name, 'global') === 0) {
                    $current = null;
                    continue;
                }
                $current = $name;
                $pools[$current] ??= [];
                continue;
            }
            $eq = strpos($line, '=');
            if ($eq === false) {
                $warnings[] = "line {$lineNo}: not a section or key=value: " . $line;
                continue;
            }
            $key = trim(substr($line, 0, $eq));
            $value = $this->stripInlineComment(substr($line, $eq + 1));
            if ($key === '') {
                $warnings[] = "line {$lineNo}: empty key";
                continue;
            }
            if ($current === null) {
                $global[$key] = $value;
            } else {
                $pools[$current][$key] = $value;
            }
        }

        return ['global' => $global, 'pools' => $pools, 'warnings' => $warnings];
    }

    /**
     * Strip a trailing ;comment from a value while respecting quotes.
     * php-fpm does not treat '#' as a comment character mid-line, only leading.
     */
    private function stripInlineComment(string $value): string
    {
        $value = trim($value);
        if ($value === '') {
            return $value;
        }
        $quote = $value[0];
        if ($quote === '"' || $quote === "'") {
            $end = strpos($value, $quote, 1);
            if ($end !== false) {
                return substr($value, 1, $end - 1);
            }
            // unterminated quote: return as-is without the opening quote
            return substr($value, 1);
        }
        $semi = strpos($value, ';');
        if ($semi !== false) {
            $value = substr($value, 0, $semi);
        }
        return trim($value);
    }
}
