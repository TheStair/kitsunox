import os
import sqlite3
import subprocess
import sys
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest

from kitsunox.util import sqlite_cache
from kitsunox.util.sqlite_cache import (
    DAY_SECONDS,
    MAX_RESETS,
    SqliteCache,
    database_bytes,
    day_of,
    prune,
)

T0 = 1_765_000_000.0  # some time on 2025-12-06


class Clock:
    def __init__(self, now: float = T0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def db(tmp_path: Path) -> Path:
    return tmp_path / "cache" / "c.sqlite"


@pytest.fixture
def cache(db: Path) -> Iterator[SqliteCache]:
    c = SqliteCache(db, "s1", clock=Clock())
    yield c
    c.close()


def rows(db: Path) -> list[tuple[str, str, bytes, int]]:
    with closing(sqlite3.connect(db)) as conn:
        return conn.execute("SELECT scope, key, value, day FROM entries ORDER BY key").fetchall()


def test_put_get_and_scopes(db: Path, cache: SqliteCache) -> None:
    assert not db.exists()  # opened on first use
    assert cache.get("k") is None
    assert db.exists()  # the directory and database are created
    cache.put("k", b"v1")
    cache.put("k", b"v2")  # replaced
    assert cache.get("k") == b"v2"
    other = SqliteCache(db, "s2")  # another scope (a new rule set): its own rows
    assert other.get("k") is None
    other.put("k", b"w")
    assert cache.get("k") == b"v2" and other.get("k") == b"w"
    other.close()
    with closing(sqlite3.connect(db)) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone() == ("wal",)


@pytest.mark.usefixtures("service_umask")
def test_database_and_its_wal_files_follow_the_umask(db: Path) -> None:
    # SQLite alone creates 0644 files; the reviewer's group shares the cache (decision 0027).
    cache = SqliteCache(db, "s")
    cache.put("k", b"v")
    try:
        for suffix in ("", "-wal", "-shm"):
            assert db.with_name(db.name + suffix).stat().st_mode & 0o777 == 0o664, suffix
    finally:
        cache.close()


def test_last_used_day_is_written_at_most_once_a_day(db: Path) -> None:
    clock = Clock()
    cache = SqliteCache(db, "s", clock=clock)
    cache.put("k", b"v")
    assert rows(db)[0][3] == day_of(T0)
    with closing(sqlite3.connect(db)) as conn:
        before = conn.execute("PRAGMA data_version").fetchone()
        cache.get("k")  # the same day: a read only
        cache.get("k")
        assert conn.execute("PRAGMA data_version").fetchone() == before
        clock.now += DAY_SECONDS
        cache.get("k")  # the next day: one write
        changed = conn.execute("PRAGMA data_version").fetchone()
        assert changed != before
        cache.get("k")
        assert conn.execute("PRAGMA data_version").fetchone() == changed
    assert rows(db)[0][3] == day_of(T0) + 1
    cache.close()


def test_none_path_values_and_unopenable_database_are_misses(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    for path in (tmp_path, blocker / "c.sqlite"):  # a directory; a parent that is a file
        cache = SqliteCache(path, "s")
        cache.put("k", b"v")  # skipped, no error
        assert cache.get("k") is None
    dangling = tmp_path / "nvme-cache"
    dangling.symlink_to(tmp_path / "wiped")  # the ephemeral disk's mount point is gone
    cache = SqliteCache(dangling / "c.sqlite", "s")
    cache.put("k", b"v")
    assert cache.get("k") is None


def test_damaged_database_is_recreated(db: Path) -> None:
    db.parent.mkdir(parents=True)
    db.write_bytes(b"\x00garbage" * 1000)
    cache = SqliteCache(db, "s")
    assert cache.get("k") is None
    cache.put("k", b"v")
    assert cache.get("k") == b"v"
    cache.close()


def test_database_damaged_while_open_starts_over(
    db: Path, cache: SqliteCache, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache.put("k", b"v")
    real = sqlite_cache.is_damaged
    monkeypatch.setattr(sqlite_cache, "is_damaged", lambda exc: True)
    conn = cache._conn
    assert conn is not None
    conn.close()  # the next statement fails; taken as damage
    assert cache.get("k") is None  # a miss; the database is deleted
    monkeypatch.setattr(sqlite_cache, "is_damaged", real)
    assert cache.get("k") is None  # recreated empty
    cache.put("k", b"v2")
    assert cache.get("k") == b"v2"


def test_repeated_damage_switches_the_cache_off(
    db: Path, cache: SqliteCache, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sqlite_cache, "is_damaged", lambda exc: True)
    for _ in range(MAX_RESETS + 1):
        cache.put("k", b"v")
        conn = cache._conn
        assert conn is not None
        conn.close()
        assert cache.get("k") is None
    cache.put("k", b"v")
    assert cache._conn is None and cache.get("k") is None  # off, never an error


def test_is_damaged_tells_damage_from_busy(tmp_path: Path) -> None:
    bad = tmp_path / "bad.sqlite"
    bad.write_bytes(b"garbage" * 1000)
    with pytest.raises(sqlite3.DatabaseError) as damaged:
        sqlite_cache.connect(bad)
    assert sqlite_cache.is_damaged(damaged.value)
    good = tmp_path / "good.sqlite"
    with (
        closing(sqlite_cache.connect(good)) as first,
        closing(sqlite_cache.connect(good, timeout=0.05)) as second,
    ):
        first.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.OperationalError) as busy:
            second.execute("INSERT INTO entries VALUES ('s', 'k', x'00', 0)")
        first.rollback()
    assert not sqlite_cache.is_damaged(busy.value)


def test_busy_database_skips_the_write_and_still_reads(db: Path) -> None:
    cache = SqliteCache(db, "s", timeout=0.05)
    cache.put("k", b"v")
    with closing(sqlite3.connect(db)) as other:
        other.execute("BEGIN IMMEDIATE")  # another process holds the write lock
        cache.put("k2", b"v2")  # waits 50 ms, then skips
        assert cache.get("k") == b"v"  # WAL: readers are not blocked
        other.rollback()
    assert cache.get("k2") is None
    assert db.exists()  # busy is not damage: nothing deleted
    cache.close()


def test_threads_share_one_cache(db: Path, cache: SqliteCache) -> None:
    def work(i: int) -> bytes | None:
        key = f"k{i % 50}"
        if cache.get(key) is None:
            cache.put(key, key.encode())
        return cache.get(key)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(work, range(2000)))
    assert results == [f"k{i % 50}".encode() for i in range(2000)]
    assert len(rows(db)) == 50


WRITER = """
import sys
from pathlib import Path
from kitsunox.util.sqlite_cache import SqliteCache
cache = SqliteCache(Path(sys.argv[1]), "s")
for i in range(int(sys.argv[2])):
    cache.put(f"{sys.argv[3]}{i}", b"x" * 100)
    assert cache.get(f"{sys.argv[3]}{i}") == b"x" * 100
cache.close()
"""


def test_two_processes_and_threads_use_one_database(db: Path, tmp_path: Path) -> None:
    script = tmp_path / "writer.py"
    script.write_text(WRITER)
    n = 300
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    proc = subprocess.Popen([sys.executable, str(script), str(db), str(n), "p"], env=env)  # noqa: S603
    cache = SqliteCache(db, "s")
    barrier = threading.Barrier(4)

    def write(prefix: str) -> None:
        barrier.wait()
        for i in range(n):
            cache.put(f"{prefix}{i}", b"y" * 100)

    threads = [threading.Thread(target=write, args=(f"t{j}-",)) for j in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert proc.wait(timeout=60) == 0
    cache.close()
    keys = {key for _, key, _, _ in rows(db)}
    assert len(keys) == 5 * n  # every write from both processes landed


def test_prune_deletes_rows_unused_for_more_than_keep_days(db: Path) -> None:
    clock = Clock()
    cache = SqliteCache(db, "s", clock=clock)
    for age in range(5):  # last used 0..4 days ago
        clock.now = T0 - age * DAY_SECONDS
        cache.put(f"age{age}", b"v")
    cache.close()
    assert prune(db, now=T0, keep_days=2) == 2  # 3 and 4 days: more than 2 whole days
    assert [key for _, key, _, _ in rows(db)] == ["age0", "age1", "age2"]
    assert prune(db, now=T0, keep_days=2) == 0


def test_prune_works_in_batches(db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sqlite_cache, "PRUNE_BATCH", 7)
    cache = SqliteCache(db, "s", clock=Clock(0.0))
    for i in range(30):
        cache.put(f"k{i}", b"v")
    cache.put("kept", b"v")
    cache.close()
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("UPDATE entries SET day = ? WHERE key = 'kept'", (day_of(T0),))
        conn.commit()
    assert prune(db, now=T0, keep_days=2) == 30
    assert [key for _, key, _, _ in rows(db)] == ["kept"]


def test_prune_of_missing_and_damaged_databases(db: Path) -> None:
    assert prune(db, now=T0, keep_days=2) == 0
    assert not db.exists()  # not created
    db.parent.mkdir(parents=True)
    db.write_bytes(b"garbage" * 1000)
    assert prune(db, now=T0, keep_days=2) == 0
    assert not db.exists()  # deleted; the next use recreates it


def test_database_bytes(db: Path, cache: SqliteCache) -> None:
    assert database_bytes(db) == 0
    cache.put("k", b"v" * 10_000)
    assert database_bytes(db) >= 10_000
