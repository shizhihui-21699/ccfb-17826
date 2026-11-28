<?php

declare(strict_types=1);

namespace OpcacheAudit\Report;

use OpcacheAudit\Audit\AuditResult;
use OpcacheAudit\Audit\Finding;
use OpcacheAudit\Audit\Severity;

/**
 * Human-readable console report.
 */
final class ConsoleReport
{
    private const COLOR = [
        'critical' => "\033[1;31m",
        'high' => "\033[31m",
        'medium' => "\033[33m",
        'low' => "\033[36m",
        'info' => "\033[37m",
        'reset' => "\033[0m",
        'bold' => "\033[1m",
        'dim' => "\033[2m",
    ];

    public function __construct(private readonly bool $useColor = true)
    {
    }

    public function render(AuditResult $result): string
    {
        $out = [];
        $out[] = $this->bold('OPcache tenant-isolation audit');
        $out[] = '';

        $counts = $result->countBySeverity();
        $out[] = sprintf(
            'Pools audited: %d    Findings: %d  (%s)',
            count($result->pools),
            count($result->findings),
            implode(', ', array_filter(
                array_map(
                    static fn (string $sev, int $n): string => $n > 0 ? "{$sev}: {$n}" : '',
                    array_keys($counts),
                    $counts
                )
            ))
        );
        $out[] = str_repeat('─', 78);
        $out[] = '';

        if ($result->findings === []) {
            $out[] = 'No isolation findings. (This does not mean the deployment is safe if the process table '
                . 'and runtime probes were not both available — see warnings below.)';
            $out[] = '';
        }

        foreach ($result->findings as $finding) {
            $out[] = $this->renderFinding($finding);
        }

        if ($result->warnings !== []) {
            $out[] = $this->bold('Warnings / notes:');
            foreach ($result->warnings as $w) {
                $out[] = '  - ' . $w;
            }
            $out[] = '';
        }

        return implode("\n", $out) . "\n";
    }

    private function renderFinding(Finding $finding): string
    {
        $sev = $finding->severity->value;
        $lines = [];
        $lines[] = $this->colorize(
            sprintf('[%s] %s', $finding->severity->label(), $finding->title),
            $sev
        );
        $lines[] = $this->dim('  id: ' . $finding->id);
        if ($finding->pools !== []) {
            $lines[] = '  pools: ' . implode(', ', $finding->pools);
        }
        foreach ($this->wrap($finding->detail, 76) as $l) {
            $lines[] = '  ' . $l;
        }
        if ($finding->evidence !== []) {
            $lines[] = '  evidence:';
            foreach ($finding->evidence as $e) {
                $lines[] = '    · ' . $e;
            }
        }
        if ($finding->remediation !== []) {
            $lines[] = '  remediation:';
            foreach ($finding->remediation as $r) {
                foreach ($this->wrap($r, 74) as $i => $l) {
                    $lines[] = $i === 0 ? '    → ' . $l : '      ' . $l;
                }
            }
        }
        $lines[] = '';
        return implode("\n", $lines);
    }

    /** @return list<string> */
    private function wrap(string $text, int $width): array
    {
        $text = preg_replace('/\s+/', ' ', trim($text)) ?? '';
        return explode("\n", wordwrap($text, $width, "\n", false));
    }

    private function bold(string $s): string
    {
        return $this->useColor ? self::COLOR['bold'] . $s . self::COLOR['reset'] : $s;
    }

    private function dim(string $s): string
    {
        return $this->useColor ? self::COLOR['dim'] . $s . self::COLOR['reset'] : $s;
    }

    private function colorize(string $s, string $severity): string
    {
        if (!$this->useColor) {
            return $s;
        }
        $c = self::COLOR[$severity] ?? '';
        return $c . $s . self::COLOR['reset'];
    }
}
