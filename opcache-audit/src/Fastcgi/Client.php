<?php

declare(strict_types=1);

namespace OpcacheAudit\Fastcgi;

/**
 * Minimal FastCGI client (responder role only).
 *
 * We deliberately do not depend on ext/http or a web server: the auditor may run
 * on the host and must talk directly to each pool's listen socket. Only the
 * subset of FCGI the probe needs is implemented.
 *
 * Wire format notes (the part people get wrong):
 *  - name/value pair lengths use the FCGI variable-length encoding:
 *    1 byte if < 128, else 4 bytes with the high bit set;
 *  - record padding must bring the content to an 8-byte boundary.
 */
final class Client
{
    private const VERSION = 1;
    private const BEGIN_REQUEST = 1;
    private const ABORT_REQUEST = 2;
    private const END_REQUEST = 3;
    private const PARAMS = 4;
    private const STDIN = 5;
    private const STDOUT = 6;
    private const STDERR = 7;
    private const RESPONDER = 1;
    private const REQUEST_ID = 1;

    public function __construct(
        private readonly string $scheme,
        private readonly string $host,
        private readonly int $port,
        private readonly string $path,
        private readonly int $timeoutSeconds = 10,
    ) {
    }

    /**
     * @param array<string,string> $params    FCGI params, must include SCRIPT_FILENAME
     * @return array{stdout:string,stderr:string,exit:int,raw:string}
     */
    public function request(array $params, string $stdin = ''): array
    {
        [$socket, $errno, $errstr] = $this->connect();
        if ($socket === false) {
            throw new FastcgiException("connect failed ({$errno}): {$errstr}");
        }

        try {
            $this->writeAll($socket, $this->encodeRequest($params, $stdin));
            return $this->readResponse($socket);
        } finally {
            @fclose($socket);
        }
    }

    /** @return array{0:resource|false,1:int,2:string} */
    private function connect(): array
    {
        if ($this->scheme === 'unix') {
            $target = 'unix://' . $this->path;
        } else {
            $target = sprintf('tcp://%s:%d', $this->host, $this->port);
        }
        $errno = 0;
        $errstr = '';
        $socket = @stream_socket_client($target, $errno, $errstr, (float) $this->timeoutSeconds);
        return [$socket, $errno, $errstr];
    }

    /** @param array<string,string> $params */
    private function encodeRequest(array $params, string $stdin): string
    {
        $out = $this->record(self::BEGIN_REQUEST, pack('nCx5', self::RESPONDER, 0));
        $out .= $this->record(self::PARAMS, $this->encodeParams($params));
        $out .= $this->record(self::PARAMS, '');
        if ($stdin !== '') {
            $out .= $this->record(self::STDIN, $stdin);
        }
        $out .= $this->record(self::STDIN, '');
        return $out;
    }

    /** @param array<string,string> $params */
    private function encodeParams(array $params): string
    {
        $out = '';
        foreach ($params as $key => $value) {
            $key = (string) $key;
            $value = (string) $value;
            $out .= $this->encodeLength(strlen($key)) . $this->encodeLength(strlen($value)) . $key . $value;
        }
        return $out;
    }

    private function encodeLength(int $n): string
    {
        if ($n < 128) {
            return chr($n);
        }
        return pack('N', $n | 0x80000000);
    }

    private function record(int $type, string $content): string
    {
        $pad = (8 - (strlen($content) % 8)) % 8;
        return pack('CCnnCx', self::VERSION, $type, self::REQUEST_ID, strlen($content), $pad)
            . $content
            . str_repeat("\0", $pad);
    }

    /** @param resource $socket */
    private function writeAll($socket, string $data): void
    {
        $length = strlen($data);
        $written = 0;
        while ($written < $length) {
            $n = @fwrite($socket, substr($data, $written));
            if ($n === false || $n === 0) {
                throw new FastcgiException('short write to FastCGI socket');
            }
            $written += $n;
        }
    }

    /**
     * @param resource $socket
     * @return array{stdout:string,stderr:string,exit:int,raw:string}
     */
    private function readResponse($socket): array
    {
        stream_set_timeout($socket, $this->timeoutSeconds);
        stream_set_blocking($socket, false);

        $raw = '';
        $idle = 0;
        $maxIdle = 50;
        while ($idle < $maxIdle) {
            $chunk = @fread($socket, 65536);
            if ($chunk === false || $chunk === '') {
                $meta = stream_get_meta_data($socket);
                if ($meta['timed_out'] || feof($socket)) {
                    break;
                }
                $idle++;
                usleep(20000);
                continue;
            }
            $idle = 0;
            $raw .= $chunk;
            // Stop as soon as we have the END_REQUEST record for our request.
            if ($this->containsEndRequest($raw)) {
                break;
            }
        }

        return $this->decodeResponse($raw);
    }

    private function containsEndRequest(string $raw): bool
    {
        $pos = 0;
        $len = strlen($raw);
        while ($pos + 8 <= $len) {
            $h = unpack('Cver/Ctype/nid/nlen/Cpad', substr($raw, $pos, 8));
            $contentLen = $h['len'];
            if ($h['type'] === self::END_REQUEST) {
                return true;
            }
            $pos += 8 + $contentLen + $h['pad'];
        }
        return false;
    }

    /**
     * @return array{stdout:string,stderr:string,exit:int,raw:string}
     */
    private function decodeResponse(string $raw): array
    {
        $stdout = '';
        $stderr = '';
        $exit = -1;
        $pos = 0;
        $len = strlen($raw);
        while ($pos + 8 <= $len) {
            $h = unpack('Cver/Ctype/nid/nlen/Cpad', substr($raw, $pos, 8));
            $pos += 8;
            $content = substr($raw, $pos, $h['len']);
            $pos += $h['len'] + $h['pad'];

            if ($h['type'] === self::STDOUT) {
                $stdout .= $content;
            } elseif ($h['type'] === self::STDERR) {
                $stderr .= $content;
            } elseif ($h['type'] === self::END_REQUEST) {
                // appStatus (4 bytes) then protocolStatus (1 byte)
                $status = unpack('NappStatus/Cproto', str_pad($content, 8, "\0"));
                $exit = (int) $status['appStatus'];
                break;
            }
        }

        return ['stdout' => $stdout, 'stderr' => $stderr, 'exit' => $exit, 'raw' => $raw];
    }
}
