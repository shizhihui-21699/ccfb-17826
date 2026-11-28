# OPcache tenant-isolation audit — verified behaviour notes

All statements below were reproduced locally against **PHP 8.5.12 / Zend OPcache 8.5.12**
(Homebrew, macOS, NTS) using throwaway `php-fpm` masters and a minimal FastCGI client.
They drive the tool's checks; where a check rests on one of these, the check cites it.

## 1. SHM is per *master*, not per *pool*

* Two pools under **one** master: `opcache_get_status()['opcache_statistics']['start_time']`
  is identical, and a script compiled by pool A is present in pool B's
  `opcache_get_status(true)['scripts']` — even when B's `open_basedir` covers only B
  and B cannot `is_readable()` the file.
* Setting a **different `opcache.lockfile_path` per pool does not help** — under one
  master the segment is created before `fork()`, so every pool inherits the same mapping.
* Two pools under **two separate masters** (same `lockfile_path`, same config dir):
  fully isolated. A's script never appears in B.
  → *The only supported way to get one cache per tenant is one master per tenant.*
* `opcache.file_cache_only=1` does **not** bypass SHM. It still allocates and shares the
  in-memory segment and pool B still sees pool A's compiled scripts. It only makes SHM
  the fallback rather than the primary.

## 2. A cached hit does not re-check the filesystem

* Pool A compiles `/ta/app.php`; `chmod 000` the file; pool B `include`s the path.
  With default `opcache.validate_permission=0` the **bytecode runs** and its output is
  produced, although `is_readable()` is false.
* `opcache.validate_permission=1` + `validate_root=1` on **both** pools makes B's include
  fail (`ok=false`). This is the *only* directive pair that stopped the cached-hit execution;
  `open_basedir` alone did **not** (cached hits are served before `open_basedir` is consulted —
  B's `open_basedir` was B-only and the include still ran).
* Therefore the dangerous configuration is: shared master **and**
  `opcache.validate_permission=0` (the default). `validate_root=1` alone is insufficient
  when both tenants live under the same filesystem root — and they usually do.

## 3. `opcache_reset()` is master-wide

* Calling `opcache_reset()` from pool A resets the segment shared with pool B
  (`start_time` unchanged but every script dropped from both pools' views).
* `opcache.restrict_api=<prefix>` gates `opcache_reset()`/`opcache_invalidate()`/status
  functions by the *requesting script path*: a tenant script gets
  `Zend OPcache API is restricted` and `reset()` returns false; a script under the prefix
  resets successfully. This is the only in-process lever a tenant has over the shared cache.

## 4. The file cache (`opcache.file_cache`) — layout, permissions, validation

* Layout: `{file_cache}/{system_id}/{absolute source path}.bin`, where `system_id` is the
  build id (32 hex chars) stored at a fixed offset in every `.bin`. Example:
  `cache/0247349a…/private/tmp/app/db.php.bin`.
* Freshly written directories are `0700` and files `0600` (owner = pool's euid).
  **But** OPcache honours pre-existing directories: a directory an attacker pre-creates
  (e.g. `0777`) stays `0777` and OPcache writes `0600` bins *into it*. So "the cache dir is
  world-writable" is not the only failure shape — a world-writable *parent* is enough for an
  attacker to pre-create the exact `system_id/<path>` tree.
* Validation on a file-cache hit compares the `.bin`'s recorded **source mtime** to the
  current file mtime. It does **not** compare source size and it does **not** hash the
  source: 
  - source changed, mtime newer → new compile, fine;
  - source changed to a *different length* but the mtime is forged (touch) to match the
    bin's stored mtime → the **planted bin executes**.
  - `opcache.validate_timestamps=0` disables even the mtime check → *any* planted bin runs.
* `opcache.file_cache_consistency_checks=1` protects the bin's internal integrity, not its
  provenance: a planted but structurally valid bin still executes (verified by planting a
  bin compiled from different source). Truncated/garbage bins are rejected and recompiled.
* **The `.bin` stores PHP string literals in clear text** — a `db.php` bin contained
  `db.internal`, `shop_rw`, `S3cr3t-Pa55w0rd-XYZ`. So a tenant who can *read* another
  tenant's cache directory can extract database credentials without executing anything.
  → relevant when the cache dir is readable by other tenants, not just writable.
* `opcache.file_cache_read_only=1` still *reads* existing bins and simply refuses to write
  new ones (new scripts still run, no `.bin` produced).

## 5. What "deploy takes effect immediately" costs

Measured on 400 generated files, one warm FPM worker:

| state | request time |
|---|---|
| warm SHM (steady state) | ~0.10 ms |
| first request after `SIGUSR2` reload (cold) | ~20 ms |
| `opcache_compile_file()` of all 400 (preload) | ~19 ms |

So the cold-start penalty per tenant reload is on the order of tens of ms for a typical
code base, paid **once per worker per reload**, not per request. The migration guidance
trades that against isolation.

Options that keep deploys instant while isolating:

* **Symlink-flip needs `revalidate_path=1` *and* `realpath_cache_size=0`.**
  Full matrix, flipping `current` → r1 to r2 on a live worker (`pm=static`,
  max_children=1), reading the response after each flip:

  | validate_timestamps | revalidate_path | realpath_cache_size | result |
  |---|---|---|---|
  | 0 | 0 | 4096K | stale |
  | 0 | 1 | 4096K | stale |
  | 0 | 0 | 0 | stale |
  | 0 | 1 | 0 | **effective** |
  | 1 | 0 | 4096K | stale |
  | 1 | 1 | 4096K | stale |
  | 1 | 0 | 0 | stale |
  | 1 | 1 | 0 | **effective** |

  So the flip is observed only when *both* `opcache.revalidate_path=1` and
  `realpath_cache_size=0` are set — regardless of `validate_timestamps`. The
  reason is two independent caches: PHP's realpath cache pins the resolved
  target of `www/current` across requests (so `revalidate_path` never sees a new
  path), and OPcache's own path index pins the entry keyed on `www/current`
  unless `revalidate_path` is on. Clearing either one alone is insufficient.
  This lets you run `validate_timestamps=0` (deterministic cache) while deploys
  switch atomically by symlink, at the cost of no realpath caching.
  *Caveat:* in-place edits to an already-loaded file remain stale under
  `validate_timestamps=0`; only symlink flips with the two settings above are
  seen. In-place editing therefore requires a reload.
* **`opcache.preload`** warms a per-tenant master at startup from a preload script, so the
  first real request does not pay compilation. `preload` is a SYSTEM directive and is
  **ignored when set per-pool** — it must be in the master's php.ini, which a per-tenant
  master makes possible (verified: classes required by preload.php are present in the
  worker, `class_P7=y`).
* **Per-tenant master + `opcache.preload` + symlink deploys** is the combination the
  migration plan recommends: isolation is structural, cold start is preloaded, deploys are
  an atomic symlink flip the worker is guaranteed to observe.

## 6. Per-pool directive scope (what you can and cannot set per tenant)

* `php_admin_value[opcache.file_cache]`, `[opcache.file_cache_only]`,
  `[opcache.validate_timestamps]`, `[opcache.validate_permission]`,
  `[opcache.validate_root]`, `[opcache.revalidate_path]`, `[opcache.revalidate_freq]`,
  `[opcache.file_update_protection]`, `[opcache.memory_consumption]`,
  `[opcache.max_accelerated_files]`, `[opcache.restrict_api]` are all `PHP_INI_SYSTEM`/
  `PERDIR` and take effect per pool (verified via a per-pool status request).
* `opcache.preload`, and the existence of the SHM segment itself, are **master-level**;
  per-pool values for `preload` are silently ignored.
* `opcache.enable` *is* per pool (a pool with `=0` reports `opcache_enabled=false`), but it
  does not give that pool its own segment — it simply stops using the shared one.
