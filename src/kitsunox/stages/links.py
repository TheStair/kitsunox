"""The link store: what ties a release to an earlier one we confirmed malicious in *another*
package (step 4 W23, decision 0037).

Every check before this one compares a package with itself. A campaign is many packages: the
same account, the same install script copied into a new name, the same webhook. The store
keeps, for 90 days, the keys that can join them, and a separate list of **seeds**: releases a
reviewer recorded as `malicious` (our own verdicts only; OSV records and npm takedowns stay
after-the-fact confirmations, decision 0016). A release that shares a key with a seed known by
the run's `as_of` gets a `campaign.*` finding (`rules/campaign.py`) in Stage 4's campaign pass.

**What is stored** (`data/links.sqlite`; one SQLite file, WAL):

- `release`: every release Stage 1 triaged: package, version, publish time, the run that saw
  it (`seen_at`, its `as_of`) and `new_like` (a first release, or a package first released at
  most `NEW_PACKAGE_DAYS` before it: the only seeds whose accounts link).
- `link_key`: account keys, written by Stage 1 (`ecosystems/npm/links.account_keys`): the
  publisher (not for trusted publishing, whose "publisher" is a CI identity) and the
  publisher's and maintainers' e-mail addresses, normalised, with no-reply and OIDC addresses
  dropped.
- `file`, `code_key`, `endpoint_key`: written by Stage 3 for the files npm runs first (the
  install hooks' targets, the entry point, `bin`) that are new or changed against the previous
  release: each file's fingerprints of at least `sketch.MIN_TOKENS` tokens (raw SHA-256,
  identifier-normalised hash, 16 MinHash bands, the sketch itself) and the strong endpoints
  it names (`endpoint_keys`: public IPs in a URL or a quoted literal, with an OID guard; OAST,
  request-catcher and tunnel hosts; Discord webhook, webhook.site and Telegram bot ids).
- `seed`: our own malicious verdicts (`seeds_from_verdicts`, written again from the verdict
  log on every Stage 4 run, `replace_seeds`): when the verdict was recorded (`known_at`) and,
  if it was later changed, when (`retracted_at`). Kept for good, as are the keys of a seed's
  release.

**How a release links** (`LinkStore.links`), for a run with `as_of` A:

- a seed counts if it was known by A and not retracted by then, and is in another package;
- **account**: the release shares an account key with a `new_like` seed published at most
  `ACCOUNT_DAYS` before it (an account taken over to publish one bad release keeps publishing
  good ones; one made for a campaign doesn't);
- **code**: a role file of the release is the same as a seed's role file (raw or
  identifier-normalised hash) or nearly the same (`sketch.jaccard` at least `sketch.JACCARD`);
- **endpoint**: a role file names the same strong endpoint as a seed's role file;
- **first owner**: a code or endpoint key the release's package already had in a release
  published before the seed's links nothing: the seed copied it from that package (a
  typosquat of the victim's entry file names the victim's own service). Since fix loop F8
  (U9-4) the package's own history says so too: with each changed role file Stage 3 records
  the same path's file in the previous release (`PriorKeys`, `prior_file`/`prior_key`), so
  ownership no longer depends on the store still holding (or ever having read) the victim's
  earlier release;
- **document frequency**: a code or endpoint key that the store holds (published by A) in at
  least `DF_LIMIT` other packages that are unrelated to the seed (no account key in common with
  the seed's release) and unlabelled (not a seed, and no OSV record covering it by A when the
  caller passes `labelled`) is generic (a vendored library, a template, a public service) and
  links nothing. An account key can't be unrelated to itself, so account
  links are bounded by `new_like` and `ACCOUNT_DAYS` instead.

Nothing here reads the clock: `as_of` and the stored times decide, so a re-score sees the seeds
the first run saw while retention keeps the rows (keys 90 days, `KEY_DAYS`; `prune`). Like the
follow-on history, the store is state outside the run: a re-score can also count, for the
document-frequency drop, a release published by A that a later run first recorded.
"""

from __future__ import annotations

import ipaddress
import re
import sqlite3
import threading
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final, Literal

from kitsunox.core.models import Record
from kitsunox.rules.static import EXAMPLE_IPS, PUBLIC_RESOLVERS
from kitsunox.util.sketch import JACCARD, CodeSketch, jaccard, unpack

# Keys of releases that are not seeds are kept this long after the run that saw them. DataDog
# campaigns span weeks to months; account false positives grow with a seed's age (analysis-4).
KEY_DAYS: Final = 90
# An account seed links releases published at most this long after it.
ACCOUNT_DAYS: Final = 90
# A seed's account links only if its release is a first release or its package was first
# released at most this long before it (`new_like`): an attacker's own new package, not a
# maintainer's account taken over once. Chosen on DataDog's tuning half: 30, 90 and 365 days
# gain the same; every package adds only samples no OSV record covers (notes/step4/w23.md).
NEW_PACKAGE_DAYS: Final = 30
# A code or endpoint key in this many other unrelated, unlabelled packages is generic.
DF_LIMIT: Final = 2
# Of each role file this much is scanned for endpoints.
MAX_ENDPOINT_BYTES: Final = 4 * 1024 * 1024
# Lookups per SQL statement (`IN (...)`).
_CHUNK: Final = 500
BUSY_TIMEOUT: Final = 30.0

Family = Literal["account", "code", "endpoint"]
SEED_SOURCE: Final = "verdict"

_SCHEMA: Final = (
    "CREATE TABLE IF NOT EXISTS release ("
    " id INTEGER PRIMARY KEY, package TEXT NOT NULL, version TEXT NOT NULL,"
    " published_at TEXT NOT NULL, seen_at TEXT NOT NULL, run_id TEXT,"
    " new_like INTEGER NOT NULL DEFAULT 0, UNIQUE (package, version))",
    "CREATE INDEX IF NOT EXISTS release_seen ON release (seen_at)",
    "CREATE TABLE IF NOT EXISTS key ("
    " id INTEGER PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL, UNIQUE (kind, value))",
    "CREATE TABLE IF NOT EXISTS link_key ("
    " key INTEGER NOT NULL, release INTEGER NOT NULL, PRIMARY KEY (key, release)) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS link_key_release ON link_key (release, key)",
    "CREATE TABLE IF NOT EXISTS file ("
    " id INTEGER PRIMARY KEY, release INTEGER NOT NULL, path TEXT NOT NULL, role TEXT NOT NULL,"
    " tokens INTEGER, sketch BLOB, UNIQUE (release, path))",
    "CREATE TABLE IF NOT EXISTS code_key ("
    " key INTEGER NOT NULL, file INTEGER NOT NULL, PRIMARY KEY (key, file)) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS code_key_file ON code_key (file, key)",
    "CREATE TABLE IF NOT EXISTS endpoint_key ("
    " key INTEGER NOT NULL, file INTEGER NOT NULL, PRIMARY KEY (key, file)) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS endpoint_key_file ON endpoint_key (file, key)",
    # The same path's file in the release's previous release (fix loop F8, U9-4): its publish
    # time, sketch and code and endpoint keys, for the first-owner test only.
    "CREATE TABLE IF NOT EXISTS prior_file ("
    " file INTEGER PRIMARY KEY, published_at TEXT NOT NULL, sketch BLOB)",
    "CREATE TABLE IF NOT EXISTS prior_key ("
    " key INTEGER NOT NULL, file INTEGER NOT NULL, PRIMARY KEY (key, file)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS seed ("
    " package TEXT NOT NULL, version TEXT NOT NULL, source TEXT NOT NULL,"
    " known_at TEXT NOT NULL, retracted_at TEXT, note TEXT NOT NULL DEFAULT '',"
    " PRIMARY KEY (package, version, source, known_at))",
)


# Whether a release (package, version) is known malware by the lookup's `as_of`.
Labelled = Callable[[str, str], bool]


@dataclass(frozen=True, slots=True)
class ReleaseKeys:
    """One release as Stage 1 records it."""

    package: str
    version: str
    published_at: datetime
    seen_at: datetime
    run_id: str | None
    new_like: bool
    accounts: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class PriorKeys:
    """A role file's same path in the release's previous release, published at `published_at`
    (fix loop F8, U9-4): what the package itself had before, for the first-owner test. Never
    linked on."""

    published_at: datetime
    sketch: CodeSketch | None
    endpoints: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class FileKeys:
    """One role file as Stage 3 records it (`sketch` None: too few tokens to link on;
    `prior`: the same path in the previous release, when it had one)."""

    package: str
    version: str
    published_at: datetime
    path: str
    role: str
    sketch: CodeSketch | None
    endpoints: tuple[tuple[str, str], ...] = ()
    prior: PriorKeys | None = None


def _code_keys(sketch: CodeSketch | None) -> list[tuple[str, str]]:
    """A sketch's code keys: the raw hash, the identifier-normalised hash, the bands."""
    if sketch is None:
        return []
    keys = [("sha256", sketch.sha256)]
    if sketch.ident is not None:
        keys.append(("ident", sketch.ident))
    keys.extend(("band", band) for band in sketch.bands())
    return keys


@dataclass(frozen=True, slots=True)
class Seed:
    """A release confirmed malicious, from `known_at` (until `retracted_at`, if ever)."""

    package: str
    version: str
    known_at: datetime
    retracted_at: datetime | None = None
    source: str = SEED_SOURCE
    note: str = ""


class CampaignLink(Record):
    """One link from a release to a seed (`LinkStore.links`): the family and kind of key, the
    key as shown to a reviewer, the file it is in (code and endpoint links), the seed release,
    how it became a seed and when, and how long after the seed's publication the release came."""

    family: Family
    kind: str
    key: str
    path: str | None = None
    seed: str
    seed_path: str | None = None
    seed_source: str
    seed_known_at: datetime
    seed_published_at: datetime
    days_after_seed: float
    similarity: float | None = None


# Strong endpoints (`endpoint_keys`). Bytes patterns, each behind a cheap substring test.
_URL_IP: Final = re.compile(rb"(?i)(?:https?|wss?|tcp|ftp)://((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")
_URL_DIGIT: Final = re.compile(rb"://\d")  # what `_URL_IP` can't match without
_QUOTED_IP: Final = re.compile(
    rb"""["'`](?<![\w.]["'`])((?:\d{1,3}\.){3}\d{1,3})(?::\d{1,5})?["'`](?![\w.])"""
)
# Object identifiers (`1.3.101.110`, `2.5.4.3`) look like addresses: the arcs that start them.
_OID_ARCS: Final = ("0.", "1.2.", "1.3.", "2.5.", "2.16.")
_OAST_HOST: Final = re.compile(
    rb"(?i)(?<![\w.-])((?:[a-z0-9-]+\.)+(?:oastify\.com|burpcollaborator\.net|interact\.sh"
    rb"|interactsh\.com|oast\.(?:fun|me|pro|site|live|online)|pipedream\.net"
    rb"|requestbin\.(?:net|com)|requestcatcher\.com|beeceptor\.com|dnslog\.cn|ceye\.io"
    rb"|canarytokens\.com))(?![\w-])"
)
_TUNNEL_HOST: Final = re.compile(
    rb"(?i)(?<![\w.-])((?:[a-z0-9-]+\.)+(?:ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com"
    rb"|serveo\.net|loca\.lt))(?![\w-])"
)
# What a host of each kind must hold, in lower case: whole names, since `interact` alone is in
# most bundles (`interactive`), whose every word the two patterns then read (decision 0055).
_HOST_HINTS: Final[dict[str, tuple[bytes, ...]]] = {
    "oast": (
        b"oastify.com",
        b"burpcollaborator.net",
        b"interact.sh",
        b"interactsh.com",
        b"oast.",
        b"pipedream.net",
        b"requestbin.",
        b"requestcatcher.com",
        b"beeceptor.com",
        b"dnslog.cn",
        b"ceye.io",
        b"canarytokens.com",
    ),
    "tunnel": (b"ngrok", b"trycloudflare.com", b"serveo.net", b"loca.lt"),
}
_PLACEHOLDER: Final = re.compile(
    r"^(?:examples?|x{2,}|your[-_]?[\w-]*|foo|bar|baz|test|random|my[-_]?\w*|api|www|abc\d*)$"
)
_WEBHOOK_SITE: Final = re.compile(
    rb"(?i)webhook\.site/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
)
_DISCORD: Final = re.compile(rb"(?i)discord(?:app)?\.com/api/webhooks/(\d{15,22})")
_TELEGRAM_URL: Final = re.compile(rb"(?i)api\.telegram\.org/bot(\d{6,12}):")
_TELEGRAM_TOKEN: Final = re.compile(rb"(?<![\d])(\d{8,10}):AA[\w-]{30,}")


def _public_ip(text: str) -> bool:
    if text.startswith(_OID_ARCS):
        return False
    try:
        address = ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return address.is_global and text not in PUBLIC_RESOLVERS and text not in EXAMPLE_IPS


def endpoint_keys(content: bytes) -> tuple[tuple[str, str], ...]:
    """The strong endpoints `content` names, as (kind, value), sorted: `ip` (public, in a URL
    or a whole quoted literal, never an OID's arcs), `oast` (OAST and request-catcher hosts),
    `tunnel` (quick-tunnel hosts; not a placeholder label nor Cloudflare's `api`), `webhook`
    (`discord/<id>`, `webhook.site/<uuid>`) and `telegram` (a bot id)."""
    data = content[:MAX_ENDPOINT_BYTES]
    found: set[tuple[str, str]] = set()
    if b"." in data and re.search(rb"\d\.\d", data):
        for pattern in (_URL_IP, _QUOTED_IP) if _URL_DIGIT.search(data) else (_QUOTED_IP,):
            for match in pattern.finditer(data):
                text = match.group(1).decode("ascii")
                if _public_ip(text):
                    found.add(("ip", text))
    low = data.lower()
    for kind, pattern in (("oast", _OAST_HOST), ("tunnel", _TUNNEL_HOST)):
        if any(hint in low for hint in _HOST_HINTS[kind]):
            for match in pattern.finditer(data):
                host = match.group(1).decode("ascii").lower()
                if not _PLACEHOLDER.match(host.split(".", 1)[0]):
                    found.add((kind, host))
    if b"webhook.site" in low:
        found.update(
            ("webhook", f"webhook.site/{m.group(1).decode().lower()}")
            for m in _WEBHOOK_SITE.finditer(data)
        )
    if b"discord" in low:
        found.update(("webhook", f"discord/{m.group(1).decode()}") for m in _DISCORD.finditer(data))
    if b"telegram" in low:
        found.update(("telegram", m.group(1).decode()) for m in _TELEGRAM_URL.finditer(data))
    if b":AA" in data:
        found.update(("telegram", m.group(1).decode()) for m in _TELEGRAM_TOKEN.finditer(data))
    return tuple(sorted(found))


def _iso(moment: datetime) -> str:
    return moment.isoformat()


def _time(text: str) -> datetime:
    return datetime.fromisoformat(text)


# The packages an account published (its `publisher` key), with each release's publish time
# (step 4 M1, gate 1's `labelled-account` route, `publisher_packages`).
_PUBLISHER_PACKAGES: Final = (
    "SELECT DISTINCT r.package, r.published_at FROM key k JOIN link_key l ON l.key = k.id"
    " JOIN release r ON r.id = l.release WHERE k.kind = 'publisher' AND k.value = ?"
)


def publisher_packages(db: sqlite3.Connection, publisher: str, before: datetime) -> frozenset[str]:
    """The packages with a release the account `publisher` published (its `publisher` key,
    `ecosystems/npm/links.account_keys`: never trusted publishing's CI identity) at or before
    `before` (step 4 M1, decision 0042)."""
    rows = db.execute(_PUBLISHER_PACKAGES, (publisher.lower(),)).fetchall()
    return frozenset(str(p) for p, at in rows if _time(str(at)) <= before)


def open_read_only(path: Path) -> sqlite3.Connection:
    """The store at `path` for reading only, writing nothing beside it: no journal mode, no
    schema, no `-shm` file (`immutable`: changes a writer has not yet checkpointed out of the
    WAL are not seen). For offline measurements and replays of a live data directory, whose
    store belongs to the collector. `sqlite3.Error` when there is none."""
    uri = f"{path.resolve().as_uri()}?mode=ro&immutable=1"
    return sqlite3.connect(uri, uri=True, check_same_thread=False)


def _chunks[T](items: Sequence[T]) -> Iterator[Sequence[T]]:
    for start in range(0, len(items), _CHUNK):
        yield items[start : start + _CHUNK]


@dataclass(frozen=True, slots=True)
class _Release:
    id: int
    package: str
    version: str
    published_at: datetime
    new_like: bool

    @property
    def name(self) -> str:
        return f"{self.package}@{self.version}"


class LinkStore:
    """The link store in one SQLite file (`path`; `:memory:` for a throwaway one). Thread-safe:
    one connection behind a lock; writes are one transaction per call."""

    def __init__(self, path: Path | str) -> None:
        self.path = path
        if isinstance(path, Path):
            path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path), timeout=BUSY_TIMEOUT, check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock:
            if str(path) != ":memory:":
                self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=NORMAL")
            for statement in _SCHEMA:
                self._db.execute(statement)
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> LinkStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Cursor]:
        with self._lock, closing(self._db.cursor()) as cursor:
            try:
                yield cursor
            except BaseException:
                self._db.rollback()
                raise
            self._db.commit()

    # ---- writes -------------------------------------------------------------------------

    @staticmethod
    def _key(cursor: sqlite3.Cursor, kind: str, value: str) -> int:
        cursor.execute("INSERT OR IGNORE INTO key (kind, value) VALUES (?, ?)", (kind, value))
        row = cursor.execute(
            "SELECT id FROM key WHERE kind = ? AND value = ?", (kind, value)
        ).fetchone()
        return int(row[0])

    @staticmethod
    def _release_id(
        cursor: sqlite3.Cursor, package: str, version: str, published_at: datetime
    ) -> int:
        cursor.execute(
            "INSERT OR IGNORE INTO release (package, version, published_at, seen_at)"
            " VALUES (?, ?, ?, ?)",
            (package, version, _iso(published_at), _iso(published_at)),
        )
        row = cursor.execute(
            "SELECT id FROM release WHERE package = ? AND version = ?", (package, version)
        ).fetchone()
        return int(row[0])

    def add_releases(self, releases: Iterable[ReleaseKeys]) -> int:
        """Record releases and their account keys (Stage 1). A release already there keeps its
        first `seen_at` and run; its `new_like` and keys are added to. Returns the count."""
        count = 0
        with self._write() as cursor:
            for release in releases:
                cursor.execute(
                    "INSERT INTO release (package, version, published_at, seen_at, run_id,"
                    " new_like) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (package, version) DO"
                    " UPDATE SET new_like = max(new_like, excluded.new_like)",
                    (
                        release.package,
                        release.version,
                        _iso(release.published_at),
                        _iso(release.seen_at),
                        release.run_id,
                        int(release.new_like),
                    ),
                )
                rid = self._release_id(
                    cursor, release.package, release.version, release.published_at
                )
                for kind, value in release.accounts:
                    cursor.execute(
                        "INSERT OR IGNORE INTO link_key (key, release) VALUES (?, ?)",
                        (self._key(cursor, kind, value), rid),
                    )
                count += 1
        return count

    def add_files(self, files: Iterable[FileKeys]) -> int:
        """Record role files with their code and endpoint keys (Stage 3). Returns the count."""
        count = 0
        with self._write() as cursor:
            for item in files:
                rid = self._release_id(cursor, item.package, item.version, item.published_at)
                sketch = item.sketch
                cursor.execute(
                    "INSERT OR IGNORE INTO file (release, path, role, tokens, sketch)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (
                        rid,
                        item.path,
                        item.role,
                        sketch.tokens if sketch else None,
                        sketch.packed() if sketch and sketch.mins else None,
                    ),
                )
                fid = int(
                    cursor.execute(
                        "SELECT id FROM file WHERE release = ? AND path = ?", (rid, item.path)
                    ).fetchone()[0]
                )
                for kind, value in _code_keys(sketch):
                    cursor.execute(
                        "INSERT OR IGNORE INTO code_key (key, file) VALUES (?, ?)",
                        (self._key(cursor, kind, value), fid),
                    )
                for kind, value in item.endpoints:
                    cursor.execute(
                        "INSERT OR IGNORE INTO endpoint_key (key, file) VALUES (?, ?)",
                        (self._key(cursor, kind, value), fid),
                    )
                if (prior := item.prior) is not None:
                    blob = prior.sketch.packed() if prior.sketch and prior.sketch.mins else None
                    cursor.execute(
                        "INSERT OR IGNORE INTO prior_file (file, published_at, sketch)"
                        " VALUES (?, ?, ?)",
                        (fid, _iso(prior.published_at), blob),
                    )
                    for kind, value in [*_code_keys(prior.sketch), *prior.endpoints]:
                        cursor.execute(
                            "INSERT OR IGNORE INTO prior_key (key, file) VALUES (?, ?)",
                            (self._key(cursor, kind, value), fid),
                        )
                count += 1
        return count

    def replace_seeds(self, seeds: Iterable[Seed], source: str = SEED_SOURCE) -> int:
        """Make `seeds` the store's seeds from `source` (the verdict log is their truth: a
        re-sync replaces the last one). Returns how many."""
        rows = sorted({s for s in seeds if s.source == source}, key=_seed_order)
        with self._write() as cursor:
            cursor.execute("DELETE FROM seed WHERE source = ?", (source,))
            cursor.executemany(
                "INSERT OR REPLACE INTO seed (package, version, source, known_at, retracted_at,"
                " note) VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        s.package,
                        s.version,
                        s.source,
                        _iso(s.known_at),
                        _iso(s.retracted_at) if s.retracted_at else None,
                        s.note,
                    )
                    for s in rows
                ],
            )
        return len(rows)

    def add_seed(self, seed: Seed) -> None:
        with self._write() as cursor:
            cursor.execute(
                "INSERT OR REPLACE INTO seed (package, version, source, known_at, retracted_at,"
                " note) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    seed.package,
                    seed.version,
                    seed.source,
                    _iso(seed.known_at),
                    _iso(seed.retracted_at) if seed.retracted_at else None,
                    seed.note,
                ),
            )

    def mark_new_like(self, releases: Iterable[tuple[str, str, datetime | None]]) -> int:
        """Set `new_like` for each (package, version, its package's first release) whose
        package was first released at most `NEW_PACKAGE_DAYS` before it (a release the store
        doesn't have, or with no first release known, is left as it is). Returns how many."""
        marked = 0
        with self._write() as cursor:
            for package, version, first in releases:
                row = cursor.execute(
                    "SELECT published_at FROM release WHERE package = ? AND version = ?",
                    (package, version),
                ).fetchone()
                if row is None or first is None:
                    continue
                if _time(str(row[0])) - first <= timedelta(days=NEW_PACKAGE_DAYS):
                    cursor.execute(
                        "UPDATE release SET new_like = 1 WHERE package = ? AND version = ?",
                        (package, version),
                    )
                    marked += 1
        return marked

    def prune(self, now: datetime, days: int = KEY_DAYS) -> int:
        """Delete releases first seen more than `days` before `now`, with their keys and
        files, except seeds' releases; then keys nothing refers to. Returns releases deleted."""
        cutoff = _iso(now - timedelta(days=days))
        with self._write() as cursor:
            doomed = [
                int(r[0])
                for r in cursor.execute(
                    "SELECT id FROM release r WHERE seen_at < ? AND NOT EXISTS (SELECT 1 FROM"
                    " seed s WHERE s.package = r.package AND s.version = r.version)",
                    (cutoff,),
                )
            ]
            for chunk in _chunks(doomed):
                marks = ",".join("?" * len(chunk))
                files = [
                    int(r[0])
                    for r in cursor.execute(
                        f"SELECT id FROM file WHERE release IN ({marks})",  # noqa: S608
                        tuple(chunk),
                    )
                ]
                for fchunk in _chunks(files):
                    fmarks = ",".join("?" * len(fchunk))
                    for table in ("code_key", "endpoint_key", "prior_key", "prior_file"):
                        cursor.execute(
                            f"DELETE FROM {table} WHERE file IN ({fmarks})",  # noqa: S608
                            tuple(fchunk),
                        )
                    cursor.execute(
                        f"DELETE FROM file WHERE id IN ({fmarks})",  # noqa: S608
                        tuple(fchunk),
                    )
                cursor.execute(
                    f"DELETE FROM link_key WHERE release IN ({marks})",  # noqa: S608
                    tuple(chunk),
                )
                cursor.execute(
                    f"DELETE FROM release WHERE id IN ({marks})",  # noqa: S608
                    tuple(chunk),
                )
            if doomed:
                cursor.execute(
                    "DELETE FROM key WHERE NOT EXISTS (SELECT 1 FROM link_key l WHERE l.key ="
                    " key.id) AND NOT EXISTS (SELECT 1 FROM code_key c WHERE c.key = key.id)"
                    " AND NOT EXISTS (SELECT 1 FROM endpoint_key e WHERE e.key = key.id)"
                    " AND NOT EXISTS (SELECT 1 FROM prior_key p WHERE p.key = key.id)"
                )
        return len(doomed)

    def sharing(self, releases: Iterable[tuple[str, str]]) -> set[tuple[str, str]]:
        """Every release (package, version) that shares an account, code or endpoint key with
        one of `releases`, whenever either was published: a superset of what `links` can
        return with those as seeds, for skipping lookups that can't link (`eval links`)."""
        out: set[tuple[str, str]] = set()
        for package, version in releases:
            for sql in (
                "SELECT DISTINCT o.package, o.version FROM release r JOIN link_key a"
                " ON a.release = r.id JOIN link_key b ON b.key = a.key JOIN release o"
                " ON o.id = b.release WHERE r.package = ? AND r.version = ?",
                "SELECT DISTINCT o.package, o.version FROM release r JOIN file sf"
                " ON sf.release = r.id JOIN code_key a ON a.file = sf.id JOIN code_key b"
                " ON b.key = a.key JOIN file f ON f.id = b.file JOIN release o"
                " ON o.id = f.release WHERE r.package = ? AND r.version = ?",
                "SELECT DISTINCT o.package, o.version FROM release r JOIN file sf"
                " ON sf.release = r.id JOIN endpoint_key a ON a.file = sf.id JOIN endpoint_key b"
                " ON b.key = a.key JOIN file f ON f.id = b.file JOIN release o"
                " ON o.id = f.release WHERE r.package = ? AND r.version = ?",
            ):
                out.update((str(p), str(v)) for p, v in self._rows(sql, (package, version)))
        return out

    def counts(self) -> dict[str, int]:
        """Rows per table, for `correlate.json` and the measurements."""
        with self._lock:
            return {
                table: int(self._db.execute(f"SELECT count(*) FROM {table}").fetchone()[0])  # noqa: S608
                for table in (
                    "release",
                    "key",
                    "link_key",
                    "file",
                    "code_key",
                    "endpoint_key",
                    "prior_file",
                    "prior_key",
                    "seed",
                )
            }

    # ---- reads --------------------------------------------------------------------------

    def _rows(self, sql: str, params: Sequence[object]) -> list[tuple[object, ...]]:
        with self._lock:
            return list(self._db.execute(sql, tuple(params)))

    def _in(self, sql: str, ids: Sequence[int], *extra: object) -> list[tuple[object, ...]]:
        """`sql` with `{in}` replaced by placeholders for each chunk of `ids`, then `extra`."""
        out: list[tuple[object, ...]] = []
        for chunk in _chunks(sorted(set(ids))):
            marks = ",".join("?" * len(chunk))
            out.extend(self._rows(sql.replace("{in}", marks), [*chunk, *extra]))
        return out

    @staticmethod
    def _release(row: Sequence[object]) -> _Release:
        return _Release(
            id=int(str(row[0])),
            package=str(row[1]),
            version=str(row[2]),
            published_at=_time(str(row[3])),
            new_like=bool(row[4]),
        )

    def all_seeds(self) -> list[Seed]:
        """Every seed, oldest first."""
        rows = self._rows(
            "SELECT package, version, source, known_at, retracted_at, note FROM seed", ()
        )
        seeds = [
            Seed(
                package=str(r[0]),
                version=str(r[1]),
                source=str(r[2]),
                known_at=_time(str(r[3])),
                retracted_at=_time(str(r[4])) if r[4] else None,
                note=str(r[5]),
            )
            for r in rows
        ]
        return sorted(seeds, key=_seed_order)

    def publisher_packages(self, publisher: str, before: datetime) -> frozenset[str]:
        """`publisher_packages` over this store."""
        with self._lock:
            return publisher_packages(self._db, publisher, before)

    def active_seeds(self, as_of: datetime) -> list[Seed]:
        """The seeds known by `as_of` and not retracted by then, oldest first."""
        return [s for s in self.all_seeds() if _active(s, as_of)]

    def links(
        self,
        releases: Iterable[tuple[str, str]],
        as_of: datetime,
        labelled: Labelled | None = None,
    ) -> dict[tuple[str, str], tuple[CampaignLink, ...]]:
        """Each of `releases` (package, version) that links to a seed active at `as_of`, with
        its links (see the module docstring), the earliest-known seed first in each family.
        Releases the store doesn't have, and releases that link to nothing, are left out.
        `labelled`: whether a release is known malware by `as_of` (an OSV record); such a
        release never makes a key generic. Called only when there are seeds."""
        seeds = self.active_seeds(as_of)
        if not seeds:
            return {}

        def at(name: str, version: str, _: datetime) -> bool:
            return labelled is not None and labelled(name, version)

        return Linker(self, seeds, at).links(releases, as_of)


def _active(seed: Seed, as_of: datetime) -> bool:
    return seed.known_at <= as_of and (seed.retracted_at is None or seed.retracted_at > as_of)


def _seed_order(seed: Seed) -> tuple[datetime, str, str, str]:
    return (seed.known_at, seed.package, seed.version, seed.source)


# Whether a release (package, version) is known malware by a time.
LabelledAt = Callable[[str, str, datetime], bool]


class Linker:
    """`LinkStore.links` for many lookups: the seeds' keys are read once, and each lookup
    (`links`) uses only the seeds active at its `as_of` and counts document frequency over the
    releases published by then. `eval links` replays a whole dataset through one; a seed added
    to the store later needs a new one."""

    def __init__(
        self, store: LinkStore, seeds: Sequence[Seed], labelled: LabelledAt | None = None
    ) -> None:
        self.store = store
        self.labelled = labelled
        by_name: dict[tuple[str, str], list[Seed]] = {}
        for seed in sorted(seeds, key=_seed_order):
            by_name.setdefault((seed.package, seed.version), []).append(seed)
        rows = []
        for package, version in sorted(by_name):
            rows += store._rows(
                "SELECT id, package, version, published_at, new_like FROM release"
                " WHERE package = ? AND version = ?",
                (package, version),
            )
        self.seeds: dict[int, tuple[_Release, tuple[Seed, ...]]] = {
            int(str(r[0])): (
                rel := LinkStore._release(r),
                tuple(by_name[(rel.package, rel.version)]),
            )
            for r in rows
        }
        ids = list(self.seeds)
        # Account keys of every seed (relatedness) and those that link (new-like seeds only).
        self.seed_accounts: dict[int, set[int]] = {i: set() for i in ids}
        for release, key in store._in(
            "SELECT release, key FROM link_key WHERE release IN ({in})", ids
        ):
            self.seed_accounts[int(str(release))].add(int(str(key)))
        self.account_keys: dict[int, list[int]] = {}
        for sid, keys in self.seed_accounts.items():
            if self.seeds[sid][0].new_like:
                for key in keys:
                    self.account_keys.setdefault(key, []).append(sid)
        # Seed role files and their code and endpoint keys.
        self.seed_files: dict[int, tuple[int, str, tuple[int, ...]]] = {}
        for fid, release, path, blob in store._in(
            "SELECT id, release, path, sketch FROM file WHERE release IN ({in})", ids
        ):
            self.seed_files[int(str(fid))] = (
                int(str(release)),
                str(path),
                unpack(blob if isinstance(blob, bytes) else None),
            )
        fids = list(self.seed_files)
        self.code_keys: dict[int, list[int]] = {}
        for key, fid in store._in("SELECT key, file FROM code_key WHERE file IN ({in})", fids):
            self.code_keys.setdefault(int(str(key)), []).append(int(str(fid)))
        self.endpoint_keys: dict[int, list[int]] = {}
        for key, fid in store._in("SELECT key, file FROM endpoint_key WHERE file IN ({in})", fids):
            self.endpoint_keys.setdefault(int(str(key)), []).append(int(str(fid)))
        self.key_text: dict[int, tuple[str, str]] = {
            int(str(r[0])): (str(r[1]), str(r[2]))
            for r in store._in(
                "SELECT id, kind, value FROM key WHERE id IN ({in})",
                [*self.account_keys, *self.code_keys, *self.endpoint_keys],
            )
        }
        # (what, item, seed) -> the releases (id, package, version, published) with the key.
        self._matches: dict[tuple[str, int, int], list[tuple[int, str, str, datetime]]] = {}
        self._accounts_of: dict[int, frozenset[int]] = {}

    def links(
        self, releases: Iterable[tuple[str, str]], as_of: datetime
    ) -> dict[tuple[str, str], tuple[CampaignLink, ...]]:
        """`LinkStore.links` at `as_of` (see there)."""
        active: dict[int, Seed] = {}
        for sid, (_, seeds) in self.seeds.items():
            # The earliest-known record of a release active at `as_of` is its seed.
            first = next((s for s in seeds if _active(s, as_of)), None)
            if first is not None:
                active[sid] = first
        if not active:
            return {}
        lookup = _Lookup(self, active, as_of)
        out: dict[tuple[str, str], tuple[CampaignLink, ...]] = {}
        for package, version in sorted(set(releases)):
            rows = self.store._rows(
                "SELECT id, package, version, published_at, new_like FROM release"
                " WHERE package = ? AND version = ?",
                (package, version),
            )
            if not rows:
                continue
            release = LinkStore._release(rows[0])
            found = lookup.account(release) + lookup.files(release)
            if found:
                out[(package, version)] = tuple(sorted(found, key=_link_order))
        return out

    # -- document frequency, cached across lookups --------------------------------------------

    def accounts(self, release: int) -> frozenset[int]:
        if release not in self._accounts_of:
            self._accounts_of[release] = frozenset(
                int(str(r[0]))
                for r in self.store._rows("SELECT key FROM link_key WHERE release = ?", (release,))
            )
        return self._accounts_of[release]

    def matches(self, what: str, item: int, seed: int) -> list[tuple[int, str, str, datetime]]:
        """The releases with seed file `item`'s code (`what` `code`: equal, or a shared band
        and Jaccard >= JACCARD) or with endpoint key `item` (`endpoint`), any publish time."""
        cache = (what, item, seed)
        if cache not in self._matches:
            if what == "code":
                rows = self._code_matches(item, self.seed_files[item][2])
            else:
                rows = self.store._rows(
                    "SELECT r.id, r.package, r.version, r.published_at FROM endpoint_key e"
                    " JOIN file f ON f.id = e.file JOIN release r ON r.id = f.release"
                    " WHERE e.key = ?",
                    (item,),
                )
            self._matches[cache] = [
                (int(str(rid)), str(p), str(v), _time(str(t))) for rid, p, v, t in rows
            ]
        return self._matches[cache]

    def _code_matches(self, sfid: int, mins: tuple[int, ...]) -> list[tuple[object, ...]]:
        keys = [k for k, files in self.code_keys.items() if sfid in files]
        rows = self.store._in(
            "SELECT c.key, f.id, f.sketch, r.id, r.package, r.version, r.published_at"
            " FROM code_key c JOIN file f ON f.id = c.file JOIN release r ON r.id = f.release"
            " WHERE c.key IN ({in})",
            keys,
        )
        out: dict[int, tuple[object, ...]] = {}
        for key, fid, blob, rid, package, version, published in rows:
            file_id = int(str(fid))
            if file_id == sfid or file_id in out:
                continue
            kind = self.key_text.get(int(str(key)), ("", ""))[0]
            if kind == "band" and (
                jaccard(mins, unpack(blob if isinstance(blob, bytes) else None)) < JACCARD
            ):
                continue
            out[file_id] = (rid, package, version, published)
        return list(out.values())


class _Lookup:
    """One `Linker.links` call: the seeds active at `as_of`."""

    def __init__(self, linker: Linker, active: Mapping[int, Seed], as_of: datetime) -> None:
        self.linker = linker
        self.active = active
        self.as_of = as_of
        self.seeded_packages = frozenset(linker.seeds[sid][0].package for sid in active)
        self._generic: dict[tuple[str, int, int], frozenset[str]] = {}
        self._history: dict[str, list[tuple[datetime, tuple[int, ...], dict[int, str]]]] = {}
        self._seed_file_keys: dict[int, frozenset[int]] = {}

    def _link(
        self,
        release: _Release,
        sid: int,
        family: Family,
        key: int | None,
        *,
        path: str | None = None,
        seed_path: str | None = None,
        similarity: float | None = None,
        shown: tuple[str, str] | None = None,
    ) -> CampaignLink:
        seed_release = self.linker.seeds[sid][0]
        seed = self.active[sid]
        kind, value = shown if shown is not None else self.linker.key_text[key or 0]
        return CampaignLink(
            family=family,
            kind=kind,
            key=value,
            path=path,
            seed=seed_release.name,
            seed_path=seed_path,
            seed_source=seed.source,
            seed_known_at=seed.known_at,
            seed_published_at=seed_release.published_at,
            days_after_seed=round(
                (release.published_at - seed_release.published_at) / timedelta(days=1), 2
            ),
            similarity=similarity,
        )

    def account(self, release: _Release) -> list[CampaignLink]:
        linker = self.linker
        if not linker.account_keys:
            return []
        rows = linker.store._rows(
            "SELECT key FROM link_key WHERE release = ? ORDER BY key", (release.id,)
        )
        found = []
        for (key,) in rows:
            for sid in linker.account_keys.get(int(str(key)), ()):
                if sid not in self.active:
                    continue
                seed = linker.seeds[sid][0]
                age = release.published_at - seed.published_at
                if seed.package == release.package or not (
                    timedelta(0) <= age <= timedelta(days=ACCOUNT_DAYS)
                ):
                    continue
                found.append(self._link(release, sid, "account", int(str(key))))
        return found

    def files(self, release: _Release) -> list[CampaignLink]:
        linker = self.linker
        if not linker.seed_files:
            return []
        files = linker.store._rows(
            "SELECT id, path, sketch FROM file WHERE release = ? ORDER BY path", (release.id,)
        )
        found: list[CampaignLink] = []
        for fid, path, blob in files:
            mins = unpack(blob if isinstance(blob, bytes) else None)
            keys = linker.store._rows("SELECT key FROM code_key WHERE file = ?", (int(str(fid)),))
            exact: dict[int, int] = {}  # seed file -> key it matched exactly
            near: set[int] = set()
            for (key,) in keys:
                kid = int(str(key))
                kind = linker.key_text.get(kid, ("", ""))[0]
                for sfid in linker.code_keys.get(kid, ()):
                    if kind == "band":
                        near.add(sfid)
                    elif sfid not in exact or kind == "sha256":
                        exact[sfid] = kid
            for sfid in sorted(set(exact) | near):
                srelease, spath, smins = linker.seed_files[sfid]
                if srelease not in self.active:
                    continue
                if linker.seeds[srelease][0].package == release.package:
                    continue
                if self._is_generic("code", sfid, release.package, srelease):
                    continue
                if self._owned_before("code", sfid, release.package, srelease):
                    continue
                if sfid in exact:
                    found.append(
                        self._link(
                            release, srelease, "code", exact[sfid], path=str(path), seed_path=spath
                        )
                    )
                    continue
                similarity = jaccard(mins, smins)
                if similarity >= JACCARD:
                    found.append(
                        self._link(
                            release,
                            srelease,
                            "code",
                            None,
                            path=str(path),
                            seed_path=spath,
                            similarity=round(similarity, 3),
                            shown=("near-duplicate", spath),
                        )
                    )
            for (key,) in linker.store._rows(
                "SELECT key FROM endpoint_key WHERE file = ? ORDER BY key", (int(str(fid)),)
            ):
                kid = int(str(key))
                for sfid in linker.endpoint_keys.get(kid, ()):
                    srelease, spath, _ = linker.seed_files[sfid]
                    if srelease not in self.active:
                        continue
                    if linker.seeds[srelease][0].package == release.package:
                        continue
                    if self._is_generic("endpoint", kid, release.package, srelease):
                        continue
                    if self._owned_before("endpoint", kid, release.package, srelease):
                        continue
                    found.append(
                        self._link(
                            release, srelease, "endpoint", kid, path=str(path), seed_path=spath
                        )
                    )
        return found

    def _owned_before(self, what: str, item: int, package: str, seed: int) -> bool:
        """Whether `package` already had the seed file's code (`what` `code`) or the endpoint
        key (`endpoint`) in a release published before the seed's release: the seed copied it
        from `package` (a typosquat or starjacking clone of the victim's entry file, which
        names the victim's own service), so it says nothing about `package` (review fix: the
        victim linked to its own copy). Since fix loop F8 (U9-4) also from the package's own
        history (`_had_before`), as the store rarely holds the victim's earlier release."""
        published = self.linker.seeds[seed][0].published_at
        return any(
            name == package and when < published
            for _, name, _, when in self.linker.matches(what, item, seed)
        ) or self._had_before(what, item, package, published)

    def _had_before(self, what: str, item: int, package: str, published: datetime) -> bool:
        """Whether a previous release of `package` published before `published` (a role
        file's `PriorKeys`, recorded with any release of the package the store holds) had the
        seed file's code (`what` `code`: an equal hash, or a shared band and Jaccard at least
        `JACCARD`) or the endpoint key `item` (`endpoint`)."""
        history = self._prior_files(package)
        if what == "endpoint":
            return any(when < published and item in keys for when, _, keys in history)
        linker = self.linker
        if item not in self._seed_file_keys:
            self._seed_file_keys[item] = frozenset(
                k for k, files in linker.code_keys.items() if item in files
            )
        seed_keys = self._seed_file_keys[item]
        smins = linker.seed_files[item][2]
        for when, mins, keys in history:
            if when >= published:
                continue
            shared = {keys[k] for k in seed_keys & keys.keys()}
            if shared - {"band"} or ("band" in shared and jaccard(mins, smins) >= JACCARD):
                return True
        return False

    def _prior_files(self, package: str) -> list[tuple[datetime, tuple[int, ...], dict[int, str]]]:
        """`package`'s prior files: (published, MinHash, key id -> kind), cached."""
        if package not in self._history:
            store = self.linker.store
            rows = store._rows(
                "SELECT p.file, p.published_at, p.sketch FROM release r JOIN file f"
                " ON f.release = r.id JOIN prior_file p ON p.file = f.id WHERE r.package = ?",
                (package,),
            )
            keys: dict[int, dict[int, str]] = {}
            for fid, key, kind in store._in(
                "SELECT p.file, p.key, k.kind FROM prior_key p JOIN key k ON k.id = p.key"
                " WHERE p.file IN ({in})",
                [int(str(r[0])) for r in rows],
            ):
                keys.setdefault(int(str(fid)), {})[int(str(key))] = str(kind)
            self._history[package] = [
                (
                    _time(str(when)),
                    unpack(blob if isinstance(blob, bytes) else None),
                    keys.get(int(str(fid)), {}),
                )
                for fid, when, blob in rows
            ]
        return self._history[package]

    def _is_generic(self, what: str, item: int, package: str, seed: int) -> bool:
        """Whether the seed file's code (`what` `code`, `item` its file id) or the endpoint key
        (`endpoint`, `item` the key id) of seed release `seed` is in `DF_LIMIT` other packages
        (published by `as_of`) unrelated to the seed (no shared account key) and unlabelled
        (neither an active seed nor `labelled` by `as_of`), not counting `package`."""
        cache = (what, item, seed)
        if cache not in self._generic:
            linker = self.linker
            seed_keys = linker.seed_accounts.get(seed, set())
            spackage = linker.seeds[seed][0].package
            others: set[str] = set()
            for rid, name, version, published in linker.matches(what, item, seed):
                if published > self.as_of:
                    continue
                if name == spackage or name in self.seeded_packages or name in others:
                    continue
                if linker.labelled is not None and linker.labelled(name, version, self.as_of):
                    continue  # known malware: not a generic use
                if seed_keys & linker.accounts(rid):
                    continue  # related to the seed through an account
                others.add(name)
            self._generic[cache] = frozenset(others)
        return len(self._generic[cache] - {package}) >= DF_LIMIT


def _link_order(link: CampaignLink) -> tuple[str, datetime, str, str, str]:
    return (link.family, link.seed_known_at, link.seed, link.kind, link.path or "")


def seeds_from_verdicts(
    records: Iterable[tuple[str, str, str, datetime]],
) -> list[Seed]:
    """Seeds from a verdict log's records (name, version, verdict, recorded at), oldest first:
    each span during which a release's verdict is `malicious`, from the record that made it so
    to the next record that didn't (`retracted_at`)."""
    open_: dict[tuple[str, str], datetime] = {}
    out: list[Seed] = []
    for name, version, verdict, at in sorted(records, key=lambda r: (r[3], r[0], r[1])):
        key = (name, version)
        if verdict == "malicious":
            open_.setdefault(key, at)
        elif key in open_:
            out.append(
                Seed(package=name, version=version, known_at=open_.pop(key), retracted_at=at)
            )
    out.extend(Seed(package=n, version=v, known_at=at) for (n, v), at in open_.items())
    return sorted(out, key=_seed_order)
