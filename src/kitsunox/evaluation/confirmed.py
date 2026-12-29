"""Which labelled releases have a confirmed payload (decision 0050): the second recall number of
live evaluation, printed under the headline and never instead of it.

An OSV `MAL-` record says a release is malware. Some records also say what it does; others carry
only a standard sentence, and then a miss can't be told from a label nobody can check. A
release's payload is confirmed by one of two things, asked of caught and missed releases alike:

- **the OSV record describes a behaviour** (`describes_behaviour`): something is left of its text
  once the publishers' standard sentences (`STANDARD_TEXT`) are taken out. `labels sync` keeps
  the ids of those records next to the label set (`LabelText`), because the set itself has no
  text. The description is the record's: it may have been written about another version of the
  same package.
- **a reviewer quotes it** (`PayloadQuote`): the file, the line, the words there and the
  tarball's SHA-256. `kitsunox live quote` finds the words in the stored tarball before it
  records them.

Our own rules firing never confirms a release: a release with such a finding is nearly always
reported, so that test would add catches and no misses. A quote has the same fault in part: it
needs a stored tarball, and nearly every catch has one while many misses were never stored. So the
second number rests on OSV's text alone, and the quotes give a figure of their own in which those
misses count (`live.DescribedRecall.with_quotes`). Whatever is not confirmed is
*unresolved*, never "clean", and the report names it.

OSV text is untrusted data: it is matched against fixed patterns, and only the answer is kept.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Final, Literal

from pydantic import Field

from kitsunox.core.models import Persisted
from kitsunox.core.run import DataDir
from kitsunox.core.store import RecordStore
from kitsunox.util.archive import extract_tar_gz
from kitsunox.util.files import append_line
from kitsunox.util.hashing import sha256_hex

# Between a record's own text and its sources' texts, and above each source's.
_FRAME: Final = re.compile(
    r"^(?:---|_-= Per source details\. .{0,60}=-_|## Source: \S+ \([0-9a-f]{0,64}\))[ \t]*$",
    re.MULTILINE,
)
# Sentences a source writes under every record: they say that a package is malicious, not what it
# does. Seen in OSV's npm export of 2026-12-29 (226,468 records); matched with runs of white
# space made one space. A new one nobody listed reads as a description, for caught and missed
# releases alike.
STANDARD_TEXT: Final = (
    # ghsa-malware, 31,971 records
    re.compile(
        r"Any computer that has this package installed or running should be considered fully "
        r"compromised\. All secrets and keys stored on that computer should be rotated "
        r"immediately from a different computer\. The package should be removed, but as full "
        r"control of the computer may have been given to an outside entity, there is no "
        r"guarantee that removing the package will remove all malicious software resulting "
        r"from installing it\."
    ),
    # amazon-inspector and records without a source, about 45,000
    re.compile(r"The package (?:\S{1,214} )?was found to contain malicious code\."),
    re.compile(
        r"The package was found to contain malicious code or consuming dependency that contains "
        r"malicious code\.?"
    ),
    re.compile(r"The package was compromised and malicious code added\."),
    # ossf-package-analysis, about 5,300: a sandbox's verdict, with nothing about the payload
    re.compile(
        r"The OpenSSF Package Analysis project identified '[^']{1,214}' @ \S{1,256} \(npm\) as "
        r"malicious\."
    ),
    re.compile(r"It is considered malicious because:"),
    re.compile(
        r"(?:- )?The package communicates with a domain associated with malicious activity\."
    ),
    re.compile(
        r"(?:- )?The package executes one or more commands associated with malicious behavior\."
    ),
)
MIN_DESCRIPTION: Final = 80  # characters left; a shorter rest is a remark, not a description
MAX_RECORD_BYTES: Final = 8 * 1024 * 1024
RECORD_ID: Final = re.compile(r"MAL-[0-9]{1,9}(?:-[0-9]{1,9})?")

QUOTES_FILE: Final = "payload-quotes.jsonl"
MIN_QUOTE, MAX_QUOTE = 8, 500  # characters

Confirmed = Literal["osv", "reviewer"]


def describes_behaviour(details: object) -> bool:
    """Whether an OSV record's `details` say more than that the package is malicious."""
    if not isinstance(details, str):
        return False
    rest = " ".join(_FRAME.sub(" ", details).split())
    for standard in STANDARD_TEXT:
        rest = standard.sub(" ", rest)
    return len(" ".join(rest.split())) >= MIN_DESCRIPTION


class LabelText(Persisted):
    """The records of one label set whose text describes a behaviour. A file of its own, not a
    field of `LabelSet`: Stage 1 loads that one on every run, and older code refuses a field it
    doesn't know."""

    ecosystem: str
    label_set: str
    source_sha256: str = Field(description="The export's, as in the label set.")
    described: tuple[str, ...] = Field(description="Record ids, sorted.")


def label_text_store(data: DataDir) -> RecordStore[LabelText]:
    """`labels/text/<ecosystem>/<label set id>.json`."""
    return RecordStore(data.root / "labels" / "text", LabelText)


@dataclass
class RecordTexts:
    """Whether a record's text describes a behaviour, from what `labels sync` kept for the label
    set, or, for a set synced before that, from a directory of raw OSV records (`<id>.json`)."""

    described: frozenset[str] | None = None
    directory: Path | None = None
    as_of: datetime | None = None
    sha256: str | None = None
    _read: dict[str, tuple[bool | None, str]] = field(default_factory=dict)

    @property
    def source(self) -> str | None:
        """`records`, `sync`, or None: no text was kept, so nothing is measured."""
        if self.directory is not None:
            return "records"
        return None if self.described is None else "sync"

    def of(self, record: str) -> bool | None:
        """None: this record's text is not known."""
        if self.directory is None:
            return None if self.described is None else record in self.described
        if record not in self._read:
            self._read[record] = self._raw(self.directory, record)
        return self._read[record][0]

    def _raw(self, directory: Path, record: str) -> tuple[bool | None, str]:
        """A raw record changed after `as_of` (or without a date) is not what the label set
        had: not known."""
        if RECORD_ID.fullmatch(record) is None:
            return None, ""
        try:
            with (directory / f"{record}.json").open("rb") as handle:
                data = handle.read(MAX_RECORD_BYTES)
            raw = json.loads(data)
            modified = datetime.fromisoformat(raw["modified"])
            if raw["id"] != record or self.as_of is None or modified > self.as_of:
                return None, sha256_hex(data)
        except OSError, ValueError, KeyError, TypeError, RecursionError:
            return None, ""
        return describes_behaviour(raw.get("details")), sha256_hex(data)

    def digest(self) -> str | None:
        """The SHA-256 of the kept file, or of the raw records read so far."""
        if self.directory is None:
            return self.sha256
        lines = "".join(f"{k} {sha}\n" for k, (_, sha) in sorted(self._read.items()))
        return sha256_hex(lines.encode())


def load_texts(
    data: DataDir, ecosystem: str, label_set: str, as_of: datetime, directory: Path | None = None
) -> RecordTexts:
    """The texts of one label set. A missing or damaged file only leaves the second number
    unmeasured: the headline doesn't depend on it."""
    if directory is not None:
        return RecordTexts(directory=directory, as_of=as_of)
    path = label_text_store(data).path(ecosystem, label_set)
    try:
        raw = path.read_bytes()
        kept = LabelText.load_json(raw)
    except FileNotFoundError, ValueError:
        return RecordTexts()
    return RecordTexts(described=frozenset(kept.described), sha256=sha256_hex(raw))


class PayloadQuote(Persisted):
    """A reviewer's evidence for one release: words at a line of a file of its tarball."""

    ecosystem: str
    name: str
    version: str
    run_id: str
    tarball: str = Field(description="SHA-256 of the tarball the words were found in.")
    file: str
    line: int
    quote: str
    by: str
    at: datetime
    note: str = ""
    withdrawn: bool = Field(default=False, description="Takes back the release's earlier quote.")

    @property
    def key(self) -> tuple[str, str]:
        return (self.name, self.version)


def check_quote(tarball: bytes, file: str, line: int, quote: str) -> None:
    """Refuse a quote that is not on that line of that file (`package/` left off, lines counted
    from 1)."""
    if not len(quote.strip()) >= MIN_QUOTE or len(quote) > MAX_QUOTE:
        raise ValueError(f"a quote is {MIN_QUOTE} to {MAX_QUOTE} characters")
    tree = extract_tar_gz(tarball, strip_components=1)
    if file not in tree:
        raise ValueError(f"the tarball has no file {file!r}")
    lines = tree[file].decode("utf-8", errors="replace").split("\n")
    if not 1 <= line <= len(lines):
        raise ValueError(f"{file!r} has {len(lines)} lines")
    if quote not in lines[line - 1]:
        raise ValueError(f"line {line} of {file!r} doesn't have that text")


def quotes_path(live: Path) -> Path:
    return live / QUOTES_FILE


def append_quote(live: Path, record: PayloadQuote) -> None:
    """Add a dated record to the log; nothing in it is ever changed."""
    append_line(quotes_path(live), record.model_dump_json().encode())


def read_quotes(
    live: Path, ecosystem: str, as_of: datetime
) -> tuple[Mapping[tuple[str, str], PayloadQuote], str | None]:
    """Each release's quote as of `as_of` (its last record, unless that withdrew it), and the
    SHA-256 of the lines used (None: none)."""
    try:
        raw = quotes_path(live).read_bytes()
    except FileNotFoundError:
        return {}, None
    digest = hashlib.sha256()
    latest: dict[tuple[str, str], PayloadQuote] = {}
    for line in raw.splitlines():
        try:
            record = PayloadQuote.load_json(line)
        except ValueError:
            continue
        if record.ecosystem == ecosystem and record.at <= as_of:
            digest.update(line + b"\n")
            latest[record.key] = record
    kept = {key: r for key, r in latest.items() if not r.withdrawn}
    return kept, digest.hexdigest() if latest else None
