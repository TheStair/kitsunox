# 0025: Stage 2 and Stage 3 caches in SQLite, not one file per entry

**Date:** 2026-12-17
**Status:** Accepted (the owner's step 2 brief, item W4)
**Revises:** the cache layout and sweep of [0006](0006-scheduled-collection-and-retention.md)'s
addendum of 2026-11-24 ("cache entries unused for 2 days are pruned"), which listed this as the
real fix after the freeze.
**Code:** `util/sqlite_cache.py` (`SqliteCache`, `prune`), `stages/static.py`
(`ContentCache`), `stages/ast.py` (`CapabilityCache`), `core/run.py` (`DataDir.cache_db`),
`core/retention.py` (`prune_caches`, `CachePruneReport`).

## Context

Stage 2 caches each file content's rule results (keyed by the rule-set fingerprint and the
content's SHA-256), and Stage 3 each file's capabilities (keyed by the extractor version, the
content's SHA-256 and the language). Both are pure: a hit gives exactly what recomputing would.
Until now each entry was one tiny JSON file under `data/cache/static/<fingerprint>/` or
`data/cache/ast/v<extractor>/`. That is ~14 files per change; each takes a 4 KB block, so about
20 GB of blocks and millions of inodes a day for well under a gigabyte of data. Each write was
also synced (`atomic_write`, ~0.8 ms). The 2-day sweep of 0006 bounded the total but walked
millions of files per prune, and "last used" leaned on `relatime` access times.

Since step 2, `data/cache/` is a symlink to the VM's 110 GB ephemeral NVMe, which Azure wipes
when it deallocates the VM.

## Decision

Each cache is **one SQLite database** under `data/cache/` (`DataDir.cache_db`):
`static.sqlite` and `ast.sqlite`. One table, `entries(scope, key, value, day)`, primary key
`(scope, key)`, `WITHOUT ROWID`, with an index on `day`:

- **Keys as before.** The scope is what makes a value stale: Stage 2's rule-set fingerprint,
  Stage 3's `v<EXTRACTOR_VERSION>`. The key is the content's SHA-256 (Stage 3:
  `<sha256>-<language>`). Values are the same JSON as the files held, read back the same way,
  so results are identical to recomputing (tests compare cached, warm and uncached results).
- **Last use, coarsely.** `day` is the UTC day (days since the epoch) the row was last written
  or read. A read rewrites it only when it is older than today, so at most once a day per row;
  a warm cache's reads stay reads.
- **Threads and processes.** One connection per cache object behind a lock, shared by a
  stage's thread pool; the rules and the parser run outside the lock. WAL mode, so a second
  process (`kitsunox eval run`, which doesn't take the data-dir lock) reads and writes the same
  database meanwhile; a write waits up to `BUSY_TIMEOUT` (10 s) for another's lock and is
  otherwise skipped. `synchronous=NORMAL`: with WAL, no fsync per write, and a crash can lose
  the last writes but not damage the file. Measured on the VM's OS disk: ~0.1 ms a write,
  ~4 us a hit, against ~0.8 ms per synced file before.
- **Never a crash.** A missing database (or directory) is created. A file SQLite calls corrupt
  or not a database is deleted with its `-wal`/`-shm` files and created again, also when found
  mid-run (at most `MAX_RESETS` times per cache object, then the cache is off for that object's
  life). A database that can't be opened (a dangling symlink after the NVMe is wiped, no space,
  no permission) or a lock that doesn't clear in time is a miss, and the value is computed.
- **Pruning.** `prune_caches` (each `collect` prune, as its own `cache-prune` step before the
  run prune, and `kitsunox data prune`, also first; so nothing that stops the run prune, such
  as an unreadable manifest, stops it) deletes rows last
  used before day `today - CACHE_KEEP_DAYS`: unused for more than 2 whole days, so 2 to 3 days
  after the last use. It deletes in batches of `PRUNE_BATCH` rows, one transaction each, so it
  never holds the write lock for long, then truncates the WAL. A database still busy past the
  timeout is named in the log line ("not pruned: ...") and pruned next time; a damaged one is
  deleted. Freed pages are reused by later writes; the file is not vacuumed.
- **The old per-file caches** (`data/cache/static/`, `data/cache/ast/`) are deleted by the
  first prune of the new code, and the log line counts their files and blocks. Their entries
  are not imported: they are a cache, and the first ticks refill it.

The prune log line now reads `caches: N entries unused for 2 days deleted (databases X GB)`,
with `, old per-file caches removed (N files, X GB)` and `, not pruned: ...` when they apply.

## Alternatives

- **One file per shard** (append-only packs): still our own format, locking and compaction to
  write and test; SQLite already gives atomic writes, concurrent readers and a busy timeout.
- **A connection per thread**: SQLite would serialise the writers anyway, through its busy
  handler (sleeps of milliseconds) instead of a Python lock (microseconds).
- **`synchronous=OFF`**: ~6x faster writes, but a power loss could leave a damaged file that
  SQLite doesn't notice and that serves wrong results. A pure cache must never be wrong.
- **Touching the day on every read**: a write per hit, which is most lookups once warm.
- **Vacuuming after a prune**: rewrites the whole file under the write lock; the space is
  reused anyway.

## Consequences

- Two files and their WAL instead of millions of inodes; the size is about the data's own.
- `ContentCache` and `CapabilityCache` now take the database's path (`None`: no cache, as
  before) and have `close()`; Stage 2 and Stage 3 close theirs at the end of a run.
- No rule or score changes, and no pipeline fingerprint changes.
- The live checkout's old code, if it runs once more against the same data directory after the
  new code's first prune, recreates per-file entries; the next new prune removes them again.
