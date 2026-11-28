# opcache-audit

Audits PHP-FPM OPcache tenant isolation on shared hosting, and produces a
per-tenant migration plan that keeps cold starts short and deploys instant.

It was written for the specific failure mode where a single `php-fpm` master
serves many customers' pools under different system users, but all pools share
one OPcache segment — so a script in one tenant's tree can be served from
another tenant's compiled cache.

```
[CRITICAL] One master, many pools: OPcache SHM is shared by construction
  id: OPCACHE-SHARED-MASTER-CONFIG
  pools: shop_a, shop_b, crm
  Configuration /etc/php-fpm.d/hosting.conf defines 3 pools (shop_a, shop_b, crm)
  for a single php-fpm master. OPcache allocates its shared-memory segment in
  the master before fork(), so all of these pools read and write one compiled
  script cache keyed by script path…
```

## What it checks

| Finding | Severity | What it means |
|---|---|---|
| `OPCACHE-SHARED-SEGMENT` | critical | Live pools report the same master and `start_time` — one segment. |
| `OPCACHE-SHARED-MASTER-CONFIG` | critical | One config file defines many pools ⇒ one master ⇒ shared SHM (works without a running server). |
| `OPCACHE-SHARED-SEGMENT-STATIC` | critical | The process table shows one master serving ≥2 pools. |
| `OPCACHE-CROSS-TENANT-HIT` | critical | A pool's live cache lists scripts under another tenant's root — actual cross-tenant hits. |
| `OPCACHE-FILE-CACHE-WRITABLE` | critical | The file cache dir (or an ancestor) is writable by other users ⇒ forged `.bin` can be planted. |
| `OPCACHE-NO-PERM-VALIDATION` | high | `validate_permission=0`; cached hits skip the source-readability check. |
| `OPCACHE-FILE-CACHE-SHARED` | high | Multiple pools share one file cache dir (bins leak string literals). |
| `OPCACHE-FILE-CACHE-NO-TIMESTAMP` | high | File cache + `validate_timestamps=0` ⇒ planted bins trusted unconditionally. |
| `OPCACHE-API-UNRESTRICTED` | medium | `restrict_api` empty ⇒ any tenant script can `opcache_reset()` the shared segment. |
| `OPCACHE-FILE-CACHE-READABLE` | medium | File cache dir is world-readable; bins expose source literals. |
| `DEPLOY-STALE-WITHOUT-REALPATH-BYPASS` | medium | `validate_timestamps=0` with a populated realpath cache won't see a symlink deploy. |

All statements the tool relies on were reproduced against PHP 8.5 / OPcache
8.5 — see [`docs/verified-behaviour.md`](docs/verified-behaviour.md).

## Usage

```sh
# Audit (structural checks only; no server needed)
bin/opcache-audit audit --no-runtime /etc/php-fpm.d/*.conf

# Audit including live probes against each pool's listen socket
bin/opcache-audit audit /etc/php-fpm.d/*.conf

# Machine-readable, and fail CI on critical findings
bin/opcache-audit audit --json --fail-on=critical /etc/php-fpm.d/*.conf

# Per-tenant migration plan; write ready-to-install configs
bin/opcache-audit plan /etc/php-fpm.d/*.conf --out=/etc/opcache-audit/
```

Runtime probing requires the auditor to reach each pool's `listen` socket
(unix or TCP). If a pool's `open_basedir` excludes the tool directory, the
probe is copied to a temporary `0700` directory under the pool's `chdir` and
removed afterwards.

## The migration plan

The plan is built on the one fact that makes isolation possible: **OPcache
shares its segment per `php-fpm` master, not per pool.** Per-pool directives
cannot separate it, and neither can `opcache.lockfile_path`. So:

1. **One tenant = one master.** Each tenant gets its own `php-fpm`
   configuration with a single pool.
2. **Deterministic cache.** `validate_timestamps=0`, so a release cannot
   half-update between requests.
3. **Defence in depth.** `validate_permission=1` + `validate_root=1`, so even a
   mistakenly shared path cannot serve unreadable bytecode.
4. **The file cache is a trust boundary.** Per-tenant directory at mode `0700`,
   owned by the pool user, outside any world-writable parent, treated as a
   fallback warm start only.
5. **Deploys are atomic symlink flips** with `opcache.revalidate_path=1`
   **and** `realpath_cache_size=0` (both are required — verified across the full
   8-combination matrix). This is the combination that lets
   `validate_timestamps=0` coexist with *instant* rollout: the worker re-resolves
   `www/current` per request, so the flip is seen on the next request with no
   reload and no stale window. The plan explains the alternative (reload the
   master, `SIGUSR2`) and when it is required.
6. **Cold start is paid once per worker, not per request.** `opcache.preload`
   compiles the tenant's hot files at master start. Because preload is a
   master-level directive (ignored per pool), the one-master-per-tenant layout
   is also what makes per-tenant preloading possible.

`bin/opcache-audit plan --out=DIR` writes, per tenant:

- `<tenant>.fpm.conf` — the master + pool config
- `<tenant>.php.ini` — `opcache.preload` / `preload_user` for the master
- `<tenant>.preload.php` — a preload stub to fill in at package time

The generated set validates as written with
`php-fpm -tt -y <tenant>.fpm.conf -c <tenant>.php.ini`.

## Requirements

- PHP 8.1+ CLI (8.2+ recommended; developed against 8.5)
- `php-fpm` for runtime probing (structural checks need only PHP)
- No Composer dependencies.

## Layout

```
bin/opcache-audit          CLI entry point
src/Fpm/                   php-fpm config parsing, pool model, process tree
src/Fastcgi/               minimal FastCGI client (responder role)
src/Probe/                 in-pool probe + driver
src/Audit/                 audit engine, findings, host posture checks
src/Migrator/              per-tenant migration planner
src/Report/                console + JSON renderers
tests/                     unit + live php-fpm e2e tests
docs/verified-behaviour.md the empirical basis for every check
```

## Tests

```sh
php tests/run-tests.php         # unit tests
php tests/run-tests.php --e2e   # also starts live php-fpm masters
```
