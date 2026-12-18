"""A pure key-value cache in one SQLite file, shared by threads and by processes.

Stage 2's rule results and Stage 3's capabilities used to be one tiny file per entry (~14 per
change, ~20 GB of 4 KB blocks a day, millions of inodes). Each is now one database under the data
directory's `cache/` (decision 0025). Rows are `(scope, key) -> value`: the scope is what makes a
value stale when it changes (a rule-set fingerprint, an extractor version), so a row never needs
invalidating; rows of an old scope are simply never read again and age out.

**Concurrency.** One connection per cache object, behind a lock, so a stage's thread pool can
share it; the work a miss does (running rules, parsing) happens outside the lock. The database is
in WAL mode, so a second process (`kitsunox eval run`) can read and write it at the same time;
a writer waits up to `BUSY_TIMEOUT` for another's write lock.

**Last use.** Each row records the UTC day (days since the epoch) it was last read or written.
A read rewrites it at most once a day per row, never on every read, so a warm cache does not
turn reads into writes. `prune` deletes rows unused for more than a given number of days.

**Never a crash.** The cache lives on the VM's ephemeral NVMe, which is wiped when the VM is
deallocated. A missing database is created; a damaged one (not a database, or corrupt) is
deleted and created again; a database that can't be opened at all (no directory, no space, no
permission) or a lock that doesn't clear in time is a miss, and the value is computed as if
nothing were cached. Being pure, the cache can lose anything without changing a result.
"""

from __future__ import annotations

import os
import sqlite3
import threading
import time
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Final

DAY_SECONDS: Final = 86400
# How long a write waits for another connection's write lock (a second process, a prune) before
# giving up and skipping the write. Writes are single rows, so a wait is normally milliseconds.
BUSY_TIMEOUT: Final = 10.0
# A damaged database found while in use is recreated at most this many times per cache object;
# past that the cache is switched off for the object's life (every lookup a miss).
MAX_RESETS: Final = 3
# Rows deleted per transaction by `prune`, so a long prune never holds the write lock for long.
PRUNE_BATCH: Final = 50_000
# Primary result codes (the low byte of an extended code) that mean the file itself is damaged.
_DAMAGED: Final = frozenset({sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB})
_SCHEMA: Final = (
    "CREATE TABLE IF NOT EXISTS entries ("
    " scope TEXT NOT NULL, key TEXT NOT NULL, value BLOB NOT NULL, day INTEGER NOT NULL,"
    " PRIMARY KEY (scope, key)) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS entries_day ON entries (day)",
)
_SIDECARS: Final = ("", "-wal", "-shm", "-journal")


def day_of(timestamp: float) -> int:
    """The UTC day of a Unix timestamp, as days since 1970-01-01."""
    return int(timestamp // DAY_SECONDS)


def is_damaged(exc: sqlite3.Error) -> bool:
    """Whether `exc` says the database file is damaged (as opposed to busy, full or missing)."""
    code = getattr(exc, "sqlite_errorcode", None)
    return isinstance(code, int) and code & 0xFF in _DAMAGED


def remove_database(path: Path) -> None:
    """Delete a database and its WAL, shared-memory and journal files, if present."""
    for suffix in _SIDECARS:
        path.with_name(path.name + suffix).unlink(missing_ok=True)


def connect(path: Path, *, timeout: float = BUSY_TIMEOUT) -> sqlite3.Connection:
    """Open (creating it and its directory if needed) a cache database in WAL mode, in autocommit
    mode, usable from any thread (callers serialise use). Raises `sqlite3.Error` or `OSError`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    # SQLite would create the file 0644, and its -wal and -shm files with the same mode. Created
    # here first, it is 0666 less the umask like any other file, so under the system service
    # (UMask=0002) the reviewer's group can share the cache (decision 0027).
    os.close(os.open(path, os.O_RDONLY | os.O_CREAT | os.O_CLOEXEC, 0o666))
    conn = sqlite3.connect(path, timeout=timeout, isolation_level=None, check_same_thread=False)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")  # with WAL: no fsync per commit; a cache
        for statement in _SCHEMA:
            conn.execute(statement)
    except BaseException:
        conn.close()
        raise
    return conn


def open_or_recreate(path: Path, *, timeout: float = BUSY_TIMEOUT) -> sqlite3.Connection | None:
    """`connect`, deleting and recreating a damaged database once; None if it still can't be
    opened (a missing directory that can't be made, no space, no permission, a lock)."""
    for attempt in range(2):
        try:
            return connect(path, timeout=timeout)
        except sqlite3.Error as exc:
            if attempt or not is_damaged(exc):
                return None
            try:
                remove_database(path)
            except OSError:
                return None
        except OSError:
            return None
    return None  # pragma: no cover - the loop always returns


class SqliteCache:
    """Values by `(scope, key)` in the database at `path`, opened on first use. `get` and `put`
    are thread-safe and never raise for the database's sake (see the module docstring). `clock`
    gives the time for the last-used day only; no value depends on it."""

    def __init__(
        self,
        path: Path,
        scope: str,
        *,
        clock: Callable[[], float] = time.time,
        timeout: float = BUSY_TIMEOUT,
    ) -> None:
        self.path = path
        self.scope = scope
        self._clock = clock
        self._timeout = timeout
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self._tried = False
        self._resets = 0

    def _connection(self) -> sqlite3.Connection | None:
        if self._conn is None and not self._tried:
            self._tried = True
            self._conn = open_or_recreate(self.path, timeout=self._timeout)
        return self._conn

    def _failed(self, exc: sqlite3.Error) -> None:
        """A busy, full or failing database: skip this operation. A damaged one: start over with
        an empty database on the next operation (up to `MAX_RESETS` times)."""
        if not is_damaged(exc) or self._conn is None:
            return
        self._conn.close()
        self._conn = None
        self._resets += 1
        if self._resets > MAX_RESETS:
            return  # stays None with `_tried` set: off for good
        try:
            remove_database(self.path)
        except OSError:
            return
        self._tried = False

    def get(self, key: str) -> bytes | None:
        """The value for `key`, or None (not cached, or the database is unavailable). A hit
        records today as the row's last use, if it isn't already."""
        with self._lock:
            conn = self._connection()
            if conn is None:
                return None
            try:
                row = conn.execute(
                    "SELECT value, day FROM entries WHERE scope = ? AND key = ?", (self.scope, key)
                ).fetchone()
            except sqlite3.Error as exc:
                self._failed(exc)
                return None
            if row is None:
                return None
            value, day = row
            today = day_of(self._clock())
            if day < today:
                try:
                    conn.execute(
                        "UPDATE entries SET day = ? WHERE scope = ? AND key = ? AND day < ?",
                        (today, self.scope, key, today),
                    )
                except sqlite3.Error as exc:  # the value is still good; the day is best effort
                    self._failed(exc)
            return bytes(value)

    def put(self, key: str, value: bytes) -> None:
        """Store `value` for `key` (replacing any), used today. Skipped if the database is
        unavailable or busy past the timeout."""
        with self._lock:
            conn = self._connection()
            if conn is None:
                return
            try:
                conn.execute(
                    "INSERT OR REPLACE INTO entries (scope, key, value, day) VALUES (?, ?, ?, ?)",
                    (self.scope, key, value, day_of(self._clock())),
                )
            except sqlite3.Error as exc:
                self._failed(exc)

    def close(self) -> None:
        """Close the connection (the last one to close checkpoints the WAL). Reopened on next
        use."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
            self._conn = None
            self._tried = False


def prune(path: Path, *, now: float, keep_days: int, timeout: float = BUSY_TIMEOUT) -> int:
    """Delete the rows of the database at `path` unused for more than `keep_days` whole days
    (last used before day `today - keep_days`), in batches; returns how many. A missing database
    is left missing; a damaged one is deleted (the next use creates it empty). Raises
    `sqlite3.Error` if the database is busy past `timeout` or fails otherwise."""
    if not path.exists():
        return 0
    cutoff = day_of(now) - keep_days
    try:
        with closing(connect(path, timeout=timeout)) as conn:
            deleted = 0
            while True:
                cursor = conn.execute(
                    "DELETE FROM entries WHERE (scope, key) IN"
                    " (SELECT scope, key FROM entries WHERE day < ? LIMIT ?)",
                    (cutoff, PRUNE_BATCH),
                )
                deleted += cursor.rowcount
                if cursor.rowcount < PRUNE_BATCH:
                    break
            # Best effort: shrink the WAL back (a reader in another process may keep it).
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            return deleted
    except sqlite3.Error as exc:
        if not is_damaged(exc):
            raise
        remove_database(path)
        return 0


def database_bytes(path: Path) -> int:
    """Bytes on disk of a database with its WAL and shared-memory files (0 if missing)."""
    total = 0
    for suffix in _SIDECARS:
        try:
            total += path.with_name(path.name + suffix).stat().st_size
        except OSError:
            continue
    return total
