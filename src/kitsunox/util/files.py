"""Small filesystem helpers."""

from __future__ import annotations

import fcntl
import os
import stat
import threading
import weakref
from array import array
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

WRITE_ATTEMPTS = 3


def atomic_write(path: Path, data: bytes) -> None:
    """Write via a temp file unique to this process and thread, then rename into place, so
    readers never see a partial file and concurrent writers of the same path don't collide.

    The temp file is read back before the rename. On 2026-10-28 one cache file (of 1.7M) held a
    TLS record followed by the intended bytes: another thread's HTTPS request had been written
    to the file descriptor the temp file reused. Checking costs a page-cache read and keeps such
    a write from ever becoming visible.

    The temp file is synced to disk before the rename. Without that, a crash can persist the
    rename but not the data: the VM went down on 2026-11-07 at 19:30Z, mid Stage 2, and left 211
    tarball blobs empty under their final names (the rename alone survived). A synced write
    costs ~0.8 ms on the VM; the directory entry itself is not synced, so a crash can still lose
    a whole recent file, which every caller already treats as never written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    for _ in range(WRITE_ATTEMPTS):
        tmp.write_bytes(data)
        if tmp.read_bytes() == data:
            sync_file(tmp)
            os.replace(tmp, path)
            return
    tmp.unlink(missing_ok=True)
    raise OSError(f"{path}: written bytes did not read back intact")


def output_temp(path: Path) -> Path:
    """The temp file `atomic_output` writes for `path`."""
    return path.with_name(f"{path.name}.tmp")


@contextmanager
def atomic_output(path: Path) -> Iterator[Path]:
    """`atomic_write` for an output written as a stream, too large to hold in memory: yields
    `<name>.tmp` next to `path` for the caller to write, then syncs it and renames it to
    `path`. A reader, and `collect`'s resume (which takes a stage output that exists as
    finished), never sees a partial file: an error or a kill before the end leaves `path` as
    it was, missing or the previous output. The temp file is removed on an error; one left by
    a kill is overwritten by the next attempt. Unlike `atomic_write`'s, its name is fixed: one
    writer at a time writes a run's outputs (under `DataDir.lock()`), and the retry's file
    then replaces the killed one's instead of leaving it behind. One left in a run that is
    never resumed is deleted when the run is pruned (`core.retention`, `TEMP_SUFFIX`). The
    file is not read back."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = output_temp(path)
    try:
        yield tmp
        sync_file(tmp)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def append_line(path: Path, line: bytes) -> None:
    """Add one line to an append-only log: one `write` on a file opened `O_APPEND`, under an
    exclusive `flock`, so several processes can write while others read. The file gets 0666 less
    the umask, like any file, so it stays group-writable where the data directory is shared
    through the kitsunox group (decision 0027)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o666)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.write(fd, line + b"\n")
        os.fsync(fd)
    finally:
        os.close(fd)  # releases the lock


def sync_file(path: Path) -> None:
    """Flush a written file's data to disk (`fsync`), for writers that rename a temp file into
    place themselves (see `atomic_write`)."""
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def group_writable_umask() -> Iterator[None]:
    """Clear the umask's group bits meanwhile, so what is created is group-writable (see
    `share_with_group`); the umask is restored after."""
    previous = os.umask(0o022)
    os.umask(previous & ~0o070)
    try:
        yield
    finally:
        os.umask(previous)


def share_with_group(root: Path) -> None:
    """Make `root` and everything under it group-writable (directories `g+rwx`, files `g+rw`),
    whatever the umask was when they were made. The data directory is shared by the service
    user and the reviewer through their group (decision 0027): a directory one of them makes
    under umask 0022 would keep the other from deleting or replacing what is in it. Links are
    neither followed nor changed."""
    for directory, _, files in os.walk(root):
        _add_mode(Path(directory), 0o070)
        for name in files:
            _add_mode(Path(directory) / name, 0o060)


def _add_mode(path: Path, bits: int) -> None:
    mode = path.lstat().st_mode
    if stat.S_ISLNK(mode) or mode & bits == bits:
        return
    path.chmod(stat.S_IMODE(mode) | bits)


class LineFile:
    """The non-empty lines of a file, read on demand by index, so a large JSONL file is never
    held in memory: only each line's offset and length are kept (16 bytes a line). Reads use
    `os.pread` on one descriptor opened up front, so threads can share it. The file must not
    be modified in place while open; replacing it (`atomic_write`) is fine, since the open
    descriptor keeps the old file. Lines keep their trailing newline (JSON parsers ignore it)."""

    def __init__(self, path: Path) -> None:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        self._closer = weakref.finalize(self, os.close, fd)
        self._fd = fd
        offsets, lengths = array("q"), array("q")
        position = 0
        with os.fdopen(os.dup(fd), "rb") as handle:
            for line in handle:
                if line.strip():
                    offsets.append(position)
                    lengths.append(len(line))
                position += len(line)
        self._offsets, self._lengths = offsets, lengths

    def __len__(self) -> int:
        return len(self._offsets)

    def __getitem__(self, index: int) -> bytes:
        offset, length = self._offsets[index], self._lengths[index]
        chunks, read = [], 0
        while read < length:
            chunk = os.pread(self._fd, length - read, offset + read)
            if not chunk:
                raise OSError(f"line {index} ends early: the file was modified in place")
            chunks.append(chunk)
            read += len(chunk)
        return b"".join(chunks)

    def close(self) -> None:
        self._closer()
