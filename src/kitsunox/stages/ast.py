"""Stage 3: capability analysis. What a version's code can do, compared with the version before.

For every JavaScript/TypeScript file of a version, `lang.javascript` lists the capabilities it
uses (network, processes, files, the whole environment, dynamic code). A version's **profile** is
the union over its files, each capability with the places it is used. The **delta** is what the
new version's profile has that the base's doesn't: code that gained the ability to reach the
network, or to run processes, is the change a reviewer needs to see.

Per-file results are a pure function of (content, language, extractor version), so they are
cached on disk by content hash; like Stage 2, a file seen in any earlier version or package is
not parsed again. See `docs/stages/ast.md`.

A file is parsed by its name (`language_for`), and also (step 4 W8) when the package runs it
as code under another name: what its code loads (`require("./s.css")`), what its install
hooks run (`node setup.foo`) and its entry points, as an ecosystem's `CodeFiles` says
(`ecosystems.npm.code_files`).

Whether a version's install code is its previous release's (`CodeChange.install_unchanged`,
step 4 W10) is `funnel.install_fingerprint`'s answer, the definition gate 2 uses too, over
the install files Stage 3 reads.

In the funnel's enforce mode (decision 0030) Stage 3 analyses only the versions gate 2 passed or
an audit draw carried on; every other version passes through unchanged, with no Stage 3
decision (its previous release is still loaded when a later version diffs against it).
"""

from __future__ import annotations

import atexit
import json
import multiprocessing
import pickle
import shutil
import tempfile
import time
import traceback
from collections import deque
from collections.abc import Callable, Generator, Iterable, Mapping, Sequence
from concurrent.futures import Executor, Future, ProcessPoolExecutor, ThreadPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from contextlib import closing
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

import httpx
from pydantic import Field

from kitsunox.core.guard import CODE_UNANALYSED, PASS_THROUGH, error_text, guarded, unanalysed
from kitsunox.core.models import (
    Candidate,
    Finding,
    PackageBatch,
    Record,
    Severity,
    StageDecision,
    VersionSnapshot,
)
from kitsunox.core.run import DataDir, EcosystemFactory
from kitsunox.ecosystems.npm.gitdep import read_manifest
from kitsunox.lang.agent_config import agent_files
from kitsunox.lang.javascript import (
    EXTRACTOR_VERSION,
    AgentWrite,
    Beacon,
    Capability,
    DecodedPayload,
    Engagement,
    Exfil,
    FileCapabilities,
    FoldedString,
    PackageLoad,
    ProgramUse,
    RemoteEval,
    RunCommand,
    Use,
    analyse_source,
    language_for,
)
from kitsunox.rules.partial import omitted_files
from kitsunox.stages.funnel import (
    TEST_SALT,
    FunnelMode,
    gate3,
    install_fingerprint,
    recorded,
    stage4_exit,
    unchanged,
)
from kitsunox.stages.ingest import write_jsonl
from kitsunox.stages.static import ArtifactFiles, Unavailable, partial_base, recorded_wide
from kitsunox.stages.triage import at_least
from kitsunox.util.formats import program_format, program_roles
from kitsunox.util.guarded import ProcessDiedError
from kitsunox.util.hashing import sha256_hex
from kitsunox.util.http import FetchMode, HttpFetcher, Snapshot
from kitsunox.util.sqlite_cache import SqliteCache

STAGE_ID: Final = "ast"
DEFAULT_THRESHOLD: Final = Severity.MEDIUM

Tree = Mapping[str, bytes]


class CapabilityCache:
    """Per-file capabilities by (content hash, language), per extractor version, in one SQLite
    database (`util.sqlite_cache`, decision 0025); `path` None: nothing is cached. Thread-safe;
    a damaged or unavailable database is a miss, never an error."""

    def __init__(self, path: Path | None, *, clock: Callable[[], float] = time.time) -> None:
        self.store = SqliteCache(path, f"v{EXTRACTOR_VERSION}", clock=clock) if path else None

    def get(self, content: bytes, language: str) -> FileCapabilities:
        """The file's capabilities. An exception from the analysis (`core.guard`: one file's
        content never fails the stage) gives a file not read whole (`FileCapabilities.unread`
        says why), which is not cached: the next run tries again."""
        key = f"{sha256_hex(content)}-{language}"
        cached = self.store.get(key) if self.store is not None else None
        if cached is not None:
            try:
                return FileCapabilities.model_validate(json.loads(cached))
            except ValueError:
                pass  # a damaged entry is a miss: recompute and overwrite it
        try:
            result = analyse_source(content, language)
        except PASS_THROUGH:
            raise
        except Exception as exc:  # one file's content must not fail the stage
            return FileCapabilities(
                language=language, parse_errors=True, uses=(), unread=error_text(exc)
            )
        if self.store is not None:
            self.store.put(key, result.model_dump_json().encode())
        return result

    def close(self) -> None:
        if self.store is not None:
            self.store.close()


class PathUse(Record):
    path: str
    use: Use


class PathPackage(Record):
    path: str
    load: PackageLoad


class PathFolded(Record):
    path: str
    folded: FoldedString


class PathDecoded(Record):
    path: str
    payload: DecodedPayload


class PathRunCommand(Record):
    path: str
    command: RunCommand


class PathRemoteEval(Record):
    path: str
    flow: RemoteEval


class PathExfil(Record):
    path: str
    flow: Exfil


class PathEngagement(Record):
    path: str
    flow: Engagement


class PathBeacon(Record):
    path: str
    beacon: Beacon


class PathAgentWrite(Record):
    path: str
    write: AgentWrite


class PathProgramUse(Record):
    path: str
    use: ProgramUse


class PathUnread(Record):
    """A file Stage 3 did not read whole (`FileCapabilities.unread`): why, and its SHA-256
    (a release that ships the same bytes again is no new failure)."""

    path: str
    why: str
    sha256: str


class Profile(Record):
    """Capabilities of one version's code, with where each is used (paths sorted); the
    packages its own files load by name (not files under `node_modules/`), the packages
    it ships under `node_modules/`, the reads of the machine's identity that run when a
    file is loaded (`FileCapabilities.identity_at_load`), the commands that run then
    (`FileCapabilities.commands_at_load`), and the strings that exist only after folding
    (`FileCapabilities.folded_strings`, step 4 W5), and the text it decodes from literals for
    calls that run it (`FileCapabilities.decoded_payloads`, step 4 W20a), and every command its
    runner calls may run (`FileCapabilities.run_commands`, step 4 W20b), and where network
    data reaches code that runs it (`FileCapabilities.remote_evals`, step 4 W20c), and where a
    secret reaches the network (`FileCapabilities.exfils`, step 4 W20d), and the writes of an
    AI coding agent's configuration (`FileCapabilities.agent_writes`, step 4 W21a), and the
    paths run as programs or copied (`FileCapabilities.program_uses`, step 4 W21c), and the
    network responses from a fixed host that reach a follow, like or join with the user's
    account (`FileCapabilities.engagements`, step 4 M4), and the files that restart themselves
    out of sight and name the machine and its user to a server (`FileCapabilities.beacons`)."""

    uses: tuple[PathUse, ...] = ()
    files_parsed: int = 0
    files_with_errors: int = 0
    packages: tuple[PathPackage, ...] = ()
    bundled: frozenset[str] = frozenset()
    identity: tuple[PathUse, ...] = ()
    commands: tuple[PathUse, ...] = ()
    folded_strings: tuple[PathFolded, ...] = ()
    decoded_payloads: tuple[PathDecoded, ...] = ()
    run_commands: tuple[PathRunCommand, ...] = ()
    remote_evals: tuple[PathRemoteEval, ...] = ()
    exfils: tuple[PathExfil, ...] = ()
    agent_writes: tuple[PathAgentWrite, ...] = ()
    engagements: tuple[PathEngagement, ...] = ()
    beacons: tuple[PathBeacon, ...] = ()
    program_uses: tuple[PathProgramUse, ...] = ()
    # The files not read whole (extractor v21, `FileCapabilities.unread`), for
    # `code.unanalysed`.
    unread: tuple[PathUnread, ...] = ()

    @property
    def capabilities(self) -> frozenset[Capability]:
        return frozenset(u.use.capability for u in self.uses)

    def where(self, capability: Capability) -> tuple[PathUse, ...]:
        return tuple(u for u in self.uses if u.use.capability == capability)


# Package files that run as code under a name `language_for` doesn't read, with the grammar to
# parse them (step 4 W8; npm: `ecosystems.npm.code_files.code_files`). The second argument
# gives a file's relative loads: (path, content, grammar) -> `FileCapabilities.local_loads`.
CodeFiles = Callable[[Tree, Callable[[str, bytes, str], Sequence[str]]], Mapping[str, str]]
# One tree's results by (path, grammar, content). The content is part of the key (fix loop
# F7, review of #6, R6-14): inline hook code has a virtual path (`package.json#scripts.<hook>.js`)
# that a tarball may also ship as a real file, and keyed by path alone the decoy's result stood
# in for the hook's code. A `bytes` key costs one hash per object; the bytes are not copied.
Parsed = dict[tuple[str, str, bytes], FileCapabilities]


def _parse(
    cache: CapabilityCache, parsed: Parsed | None, path: str, content: bytes, language: str
) -> FileCapabilities:
    """`cache.get`, kept in `parsed` (one version's files) so that each file is looked up
    once however many of the version's profiles read it."""
    if parsed is None:
        return cache.get(content, language)
    key = (path, language, content)
    if key not in parsed:
        parsed[key] = cache.get(content, language)
    return parsed[key]


def find_code_files(
    tree: Tree, cache: CapabilityCache, find: CodeFiles | None, parsed: Parsed | None = None
) -> dict[str, str]:
    """The files of `tree` that run as code under another name (`CodeFiles`); none without
    `find`."""
    if find is None:
        return {}
    return dict(
        find(
            tree,
            lambda path, content, language: (
                _parse(cache, parsed, path, content, language).local_loads
            ),
        )
    )


def profile(
    tree: Tree,
    cache: CapabilityCache,
    *,
    paths: frozenset[str] | None = None,
    code: Mapping[str, str] | None = None,
    parsed: Parsed | None = None,
) -> Profile:
    """The profile of `tree`, or of only `paths` within it (e.g. an install script's files).
    `code`: files parsed whatever their name, with their grammar (`find_code_files`); `parsed`:
    results already looked up for this version (`_parse`)."""
    uses: list[PathUse] = []
    identity: list[PathUse] = []
    commands: list[PathUse] = []
    folded: list[PathFolded] = []
    decoded: list[PathDecoded] = []
    run: list[PathRunCommand] = []
    remote: list[PathRemoteEval] = []
    sent: list[PathExfil] = []
    agent: list[PathAgentWrite] = []
    engaged: list[PathEngagement] = []
    hidden: list[PathBeacon] = []
    programs: list[PathProgramUse] = []
    unread: list[PathUnread] = []
    packages: list[PathPackage] = []
    bundled: set[str] = set()
    count = errors = 0
    for path in sorted(tree):
        if paths is not None and path not in paths:
            continue
        vendored = bundled_package(path)
        if vendored is not None:
            bundled.add(vendored)
        language = language_for(path) or (code.get(path) if code else None)
        if language is None:
            continue
        result = _parse(cache, parsed, path, tree[path], language)
        count += 1
        errors += result.parse_errors
        uses.extend(PathUse(path=path, use=use) for use in result.uses)
        identity.extend(PathUse(path=path, use=use) for use in result.identity_at_load)
        commands.extend(PathUse(path=path, use=use) for use in result.commands_at_load)
        folded.extend(PathFolded(path=path, folded=f) for f in result.folded_strings)
        decoded.extend(PathDecoded(path=path, payload=p) for p in result.decoded_payloads)
        run.extend(PathRunCommand(path=path, command=c) for c in result.run_commands)
        remote.extend(PathRemoteEval(path=path, flow=f) for f in result.remote_evals)
        sent.extend(PathExfil(path=path, flow=f) for f in result.exfils)
        agent.extend(PathAgentWrite(path=path, write=w) for w in result.agent_writes)
        engaged.extend(PathEngagement(path=path, flow=f) for f in result.engagements)
        hidden.extend(PathBeacon(path=path, beacon=b) for b in result.beacons)
        programs.extend(PathProgramUse(path=path, use=u) for u in result.program_uses)
        if result.unread:
            unread.append(PathUnread(path=path, why=result.unread, sha256=sha256_hex(tree[path])))
        if vendored is None:
            packages.extend(PathPackage(path=path, load=load) for load in result.packages)
    return Profile(
        uses=tuple(uses),
        files_parsed=count,
        files_with_errors=errors,
        packages=tuple(packages),
        bundled=frozenset(bundled),
        identity=tuple(identity),
        commands=tuple(commands),
        folded_strings=tuple(folded),
        decoded_payloads=tuple(decoded),
        run_commands=tuple(run),
        remote_evals=tuple(remote),
        exfils=tuple(sent),
        agent_writes=tuple(agent),
        engagements=tuple(engaged),
        beacons=tuple(hidden),
        program_uses=tuple(programs),
        unread=tuple(unread),
    )


def bundled_package(path: str) -> str | None:
    """The package a file under `node_modules/` belongs to (the outermost one), or None."""
    parts = path.split("/")
    if "node_modules" not in parts:
        return None
    rest = parts[parts.index("node_modules") + 1 :]
    if rest and rest[0].startswith("@"):
        return "/".join(rest[:2]) if len(rest) > 1 else None
    return rest[0] if rest else None


def added(base: Profile | None, new: Profile) -> frozenset[Capability]:
    """Capabilities `new` has that `base` doesn't; everything, for a new package."""
    return new.capabilities - (base.capabilities if base else frozenset())


class CodeChange(Record):
    """What a Stage 3 rule sees for one version: its capability profile, the profile of the
    version before it (None for a new package), the profile of the files its install
    scripts run (None if it has no install script naming a package file), and the profile of
    the files loading it runs (`LoadEntries`; None if the stage was given none or the version
    has no entry file)."""

    snapshot: VersionSnapshot
    before: Profile | None
    after: Profile
    install: Profile | None = None
    install_before: Profile | None = None
    # The files the install hooks name (`InstallEntries`), for diffing: path -> bytes, each cut
    # at MAX_INSTALL_FILE_BYTES. `install_files_before` is None when there is no base.
    install_files: dict[str, bytes] = Field(default_factory=dict)
    install_files_before: dict[str, bytes] | None = None
    previous_version: str | None = None
    # Commands the version's own build files make its install run besides the hooks
    # (`BuildCommands`; npm: `binding.gyp`'s actions and command expansions). Empty when the
    # ecosystem has none or the stage was given no `build_commands`.
    build_commands: tuple[str, ...] = ()
    # The agent configuration the install code may copy (`agent_config.agent_files`: skills,
    # agent settings and the scripts their hooks name), when it names an agent directory.
    agent_files: dict[str, bytes] = Field(default_factory=dict)
    load: Profile | None = None
    # Whether installing this version runs exactly what installing `previous_version` ran
    # (step 4 W10): its install files, hook commands, gyp commands and registry hooks have the
    # same `funnel.install_fingerprint`. None: a new package, no base (the previous release's
    # files unavailable, or read partially for a version read whole), or install code that
    # wasn't read whole (a partial read that may have left some out).
    install_unchanged: bool | None = None
    # The version's file paths (the tree's keys; step 4 W13d): whether the package ships a
    # file a rule sees named (`npm.install-download`'s `[exe]`). None: not given.
    shipped: frozenset[str] | None = None
    # The previous release's registry metadata (`change.previous`'s manifest; step 4 W15),
    # given with its install files: its hook commands and identity (`repository`, `homepage`),
    # for a rule that compares what the previous release's install code did
    # (`npm.install-download`'s form continuity). None when there is no base.
    manifest_before: dict[str, Any] | None = None
    # The native programs the version ships (step 4 W21c): path -> SHA-256 of each file whose
    # header is an ELF, PE or Mach-O program's (`util.formats.program_format`; for a partial
    # read, also the binaries it only kept the head of). `programs_before`: the previous
    # release's, None when there is no base. None: not given.
    programs: dict[str, str] | None = None
    programs_before: dict[str, str] | None = None
    # What each of `programs` is by its header (fix loop F4, R8-12; `util.formats.program_roles`:
    # `program`, `library`, `windows`, `macos`), so that a name's claim (`.node`, `.exe`) is
    # believed only when the bytes agree. None: not given (no claim is believed).
    program_roles: dict[str, frozenset[str]] | None = None

    @property
    def added(self) -> frozenset[Capability]:
        return added(self.before, self.after)


class CodeRule(Protocol):
    @property
    def id(self) -> str: ...

    @property
    def version(self) -> int: ...

    def evaluate_code(self, change: CodeChange) -> Sequence[Finding]: ...


class SourcesOf(Protocol):
    """Package files (and inline code under virtual paths) a tree runs for some purpose, as
    path -> code. `code`: the tree's files that run as code under another name, with their
    grammar (`CodeFiles`); they are read and followed as code."""

    def __call__(
        self, files: Tree, code: Mapping[str, str] | None = None, /
    ) -> Mapping[str, bytes]: ...


# What an install script runs, as path -> code: the files its command names, and code it passes
# inline (an ecosystem's choice of virtual path). `ecosystems.npm.install.install_sources`.
InstallEntries = SourcesOf
# The commands a tree's build files run at install, besides its hooks (an ecosystem's choice:
# `ecosystems.npm.install.gyp_commands`).
BuildCommands = Callable[[Tree], Sequence[str]]
# The files of a tree that loading the package runs: its entry points and the package files
# they load (an ecosystem's choice: `ecosystems.npm.entry.load_sources`).
LoadEntries = SourcesOf
MAX_INSTALL_FILE_BYTES: Final = 256 * 1024  # of each install file kept for the diff


class LinkSink[B](Protocol):
    """Where Stage 3 hands each version it reads for the link store (step 4 W23,
    `stages/links.py`; npm: `ecosystems.npm.links.FileKeySink`). `base` gives what a later
    version is compared with (its role files' hashes; since fix loop F8 also their keys and
    the release's publish time, the package's own history for the first-owner test); the
    call records the version's new or changed role files against its previous release's
    `base` (None: no base). Must be thread-safe."""

    def base(self, snapshot: VersionSnapshot, tree: Tree, /) -> B: ...

    def __call__(self, snapshot: VersionSnapshot, tree: Tree, base: B | None, /) -> None: ...


@runtime_checkable
class CollectingLinkSink[B](LinkSink[B], Protocol):
    """A `LinkSink` that keeps what it is handed for one write after the stage (npm's
    `FileKeySink`). With worker processes (`ast_run_in_processes`, decision 0041) each worker
    has its own, made by calling the parent's type with no arguments; after each batch the
    worker hands back what it `taken`, and the parent `extend`s its own with it, so the stage
    ends with the same records in the sink as with threads (`taken` sorts them)."""

    def taken(self) -> list[Any]: ...

    def extend(self, records: Iterable[Any], /) -> None: ...


@dataclass(frozen=True)
class Reading:
    """One version's code as Stage 3 reads it: its profile, its install code's profile and
    files (each cut at MAX_INSTALL_FILE_BYTES), the profile of what loading it runs, the
    files it parses under names `language_for` doesn't read (`find_code_files`), and the
    fingerprint of its install code (`funnel.install_fingerprint` over the whole install
    files; None without `InstallEntries`, or when its install code wasn't read whole)."""

    after: Profile
    install: Profile | None
    install_files: dict[str, bytes]
    load: Profile | None
    code: dict[str, str]
    fingerprint: str | None = None
    programs: dict[str, str] = field(default_factory=dict)
    program_roles: dict[str, frozenset[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class Ecosystem:
    """An ecosystem's choices for Stage 3 (`InstallEntries`, `LoadEntries`, `CodeFiles`)."""

    install_entries: InstallEntries | None = None
    load_entries: LoadEntries | None = None
    code_files: CodeFiles | None = None


def read(
    tree: Tree,
    cache: CapabilityCache,
    ecosystem: Ecosystem,
    manifest: Mapping[str, Any],
    *,
    load: bool = True,
) -> Reading:
    """`tree` as Stage 3 reads it (`Reading`; `manifest`: the version's registry metadata, for
    its install fingerprint; `load` False: no load profile, for a base). Each file is looked up
    once (`_parse`), and the install sources are worked out once."""
    parsed: Parsed = {}
    code = find_code_files(tree, cache, ecosystem.code_files, parsed)
    given = code or None
    sources: Mapping[str, bytes] = {}
    fingerprint = None
    if (entries := ecosystem.install_entries) is not None:
        sources = entries(tree, given)
        fingerprint = install_fingerprint(
            tree, manifest, lambda files: entries(files, given), sources
        )
    paths = (
        frozenset(ecosystem.load_entries(tree, given))
        if load and ecosystem.load_entries
        else frozenset()
    )
    return Reading(
        after=profile(tree, cache, code=code, parsed=parsed),
        install=profile(sources, cache, code=code, parsed=parsed) if sources else None,
        install_files={
            path: bytes(sources[path][:MAX_INSTALL_FILE_BYTES]) for path in sorted(sources)
        },
        # the load profile reads real package files only, so `paths`
        load=profile(tree, cache, paths=paths, code=code, parsed=parsed) if paths else None,
        code=code,
        fingerprint=fingerprint,
        programs=(programs := shipped_programs(tree)),
        program_roles=shipped_roles(tree, programs),
    )


_PROGRAM_MAGIC: Final = (
    b"\x7fELF",
    b"\xfe\xed\xfa",
    b"\xce\xfa\xed",
    b"\xcf\xfa\xed",
    b"\xca\xfe",
    b"MZ",
)


def shipped_programs(tree: Tree) -> dict[str, str]:
    """The native programs in `tree` (`CodeChange.programs`): path -> SHA-256."""
    out = {
        path: sha256_hex(content)
        for path, content in sorted(tree.items())
        if content.startswith(_PROGRAM_MAGIC) and program_format(content) is not None
    }
    for omitted in omitted_files(tree):
        if omitted.head and program_format(omitted.head, head=True) is not None:
            out.setdefault(omitted.path, omitted.sha256)
    return out


def shipped_roles(tree: Tree, programs: Mapping[str, str]) -> dict[str, frozenset[str]]:
    """What each shipped program is by its header (`CodeChange.program_roles`); a partial
    read's program by the head it kept."""
    heads = {omitted.path: omitted.head for omitted in omitted_files(tree)}
    out: dict[str, frozenset[str]] = {}
    for path in programs:
        content = tree[path] if path in tree else heads.get(path, b"")
        out[path] = frozenset(program_roles(content))
    return out


def analyse_batch(
    batch: PackageBatch,
    trees: Callable[[VersionSnapshot], Tree | Unavailable],
    cache: CapabilityCache,
    rules: Sequence[CodeRule],
    *,
    install_entries: InstallEntries | None = None,
    build_commands: BuildCommands | None = None,
    load_entries: LoadEntries | None = None,
    code_files: CodeFiles | None = None,
    threshold: Severity = DEFAULT_THRESHOLD,
    salt: bytes = TEST_SALT,
    mode: FunnelMode = "shadow",
    links: LinkSink[Any] | None = None,
) -> PackageBatch:
    """Run Stage 3 on a batch. Each version is compared with its `change.previous` (the base,
    or an earlier version in the batch), so a capability is attributed to the version that
    gained it, even if a later version in the burst drops it again. A version with no previous
    is a new package even if the batch holds an earlier placeholder (`0.0.0-stage` before
    `1.4.0`): npm says nothing came before it, so it gained nothing. A previous that is
    neither the base nor in the batch is fetched (`@bike4mind/cli` publishes snapshots of many
    branches at once, each following its own branch's last snapshot; without its files every
    capability of their install code counted as new). A previous whose files are unavailable
    leaves nothing to compare with, so `before` is None as well.

    Each decision is gate 3's (`funnel.gate3`, decision 0030) over the version's Stage 1-3
    findings: `forwarded` is the gate's, `flagged` says whether Stage 3's own findings reached
    `threshold`. `salt`: the audit draw's. In enforce `mode` a version an earlier gate stopped
    (`funnel.stage4_exit`: a drop no audit draw carries on, or no files) is not analysed and
    passes through as it came, with no Stage 3 decision; it is loaded only as a later
    version's previous release. `code_files`: the ecosystem's `CodeFiles` (step 4 W8).
    `links` (step 4 W23): each version analysed is handed to it with its tree and its previous
    release's `LinkSink.base` (None when that release's files weren't loaded); findings don't
    change."""
    ecosystem = Ecosystem(install_entries, load_entries, code_files)
    readings: dict[str, Reading] = {}
    unavailable: set[str] = set()
    link_bases: dict[str, Any] = {}

    def load(snapshot: VersionSnapshot) -> None:
        tree = trees(snapshot)
        if isinstance(tree, Unavailable):
            unavailable.add(snapshot.ref.version)
            return
        try:
            readings[snapshot.ref.version] = read(
                tree, cache, ecosystem, snapshot.manifest, load=False
            )
        except PASS_THROUGH:
            raise
        except Exception:  # a base Stage 3 can't read is no base: every capability is new
            unavailable.add(snapshot.ref.version)
            return
        if links is not None:
            _link_base(links, link_bases, snapshot, tree)

    if batch.base is not None:
        load(batch.base)
    updated = []
    for candidate in batch.versions:
        if mode == "enforce" and stage4_exit(candidate) is not None:
            updated.append(candidate)
            continue
        snapshot = candidate.change.new
        previous = candidate.change.previous
        if (
            previous is not None
            and previous.ref.version not in readings
            and previous.ref.version not in unavailable
            and not partial_base(trees, snapshot, previous)
        ):
            load(previous)
        # A base read partially is no base for a version read whole (decision 0021).
        base = (
            readings.get(previous.ref.version)
            if previous and not partial_base(trees, snapshot, previous)
            else None
        )
        tree = trees(snapshot)
        if isinstance(tree, Unavailable):
            decision = StageDecision(
                stage=STAGE_ID,
                forwarded=False,
                reason=f"files unavailable: {tree.reason}",
                flagged=False,
            )
            updated.append(_gated(_with(candidate, (), decision), salt))
            continue
        try:
            reading = read(tree, cache, ecosystem, snapshot.manifest)
            change = _change(
                snapshot,
                tree,
                reading,
                base,
                previous.ref.version if previous else None,
                build_commands,
                previous.manifest if previous else None,
            )
        except PASS_THROUGH:
            raise
        except Exception as exc:  # `core.guard`: this version's finding, never the stage's
            failed = unanalysed(CODE_UNANALYSED, "Stage 3's reading of the files", error_text(exc))
            decision = StageDecision(
                stage=STAGE_ID,
                forwarded=True,
                reason=f"rules: {CODE_UNANALYSED}",
                flagged=True,
            )
            updated.append(_gated(_with(candidate, (failed,), decision), salt))
            continue
        findings = tuple(
            f
            for rule in rules
            for f in guarded(
                CODE_UNANALYSED, f"Stage 3 rule `{rule.id}`", partial(rule.evaluate_code, change)
            )
        )
        flagged = sorted({f.rule_id for f in findings if at_least(f.severity, threshold)})
        decision = StageDecision(
            stage=STAGE_ID,
            forwarded=bool(flagged),
            reason=f"rules: {', '.join(flagged)}" if flagged else "no signal",
            flagged=bool(flagged),
        )
        updated.append(_gated(_with(candidate, findings, decision), salt))
        readings[snapshot.ref.version] = reading
        if links is not None:
            base_keys = link_bases.get(previous.ref.version) if previous else None
            try:
                links(snapshot, tree, base_keys)
            except PASS_THROUGH:
                raise
            except Exception:  # noqa: S110 - the link store misses this version, nothing else
                pass
            _link_base(links, link_bases, snapshot, tree)
    return batch.model_copy(update={"versions": tuple(updated)})


def _link_base(
    links: LinkSink[Any], bases: dict[str, Any], snapshot: VersionSnapshot, tree: Tree
) -> None:
    """`links.base(snapshot, tree)` kept as the version's; a tree whose keys can't be read has
    none (a later version is then compared with no base: all its role files count as new)."""
    try:
        bases[snapshot.ref.version] = links.base(snapshot, tree)
    except PASS_THROUGH:
        raise
    except Exception:  # noqa: S110 - `core.guard`: one package never fails the stage
        pass


def _change(
    snapshot: VersionSnapshot,
    tree: Tree,
    reading: Reading,
    base: Reading | None,
    previous_version: str | None,
    build_commands: BuildCommands | None,
    previous_manifest: Mapping[str, Any] | None = None,
) -> CodeChange:
    return CodeChange(
        snapshot=snapshot,
        before=base.after if base else None,
        after=reading.after,
        install=reading.install,
        install_before=base.install if base else None,
        install_files=reading.install_files,
        install_files_before=base.install_files if base else None,
        previous_version=previous_version,
        build_commands=tuple(build_commands(tree)) if build_commands else (),
        agent_files=agent_files(tree, reading.install_files),
        load=reading.load,
        shipped=frozenset(tree),
        programs=reading.programs,
        program_roles=reading.program_roles,
        programs_before=base.programs if base is not None else None,
        manifest_before=(
            dict(previous_manifest) if base is not None and previous_manifest is not None else None
        ),
        install_unchanged=(
            unchanged(reading.fingerprint, base.fingerprint)
            if base is not None and previous_version is not None
            else None
        ),
    )


def code_change(
    snapshot: VersionSnapshot,
    tree: Tree,
    base_tree: Tree | None,
    cache: CapabilityCache,
    install_entries: InstallEntries | None = None,
    previous_version: str | None = None,
    build_commands: BuildCommands | None = None,
    load_entries: LoadEntries | None = None,
    code_files: CodeFiles | None = None,
    *,
    previous_manifest: Mapping[str, Any] | None = None,
) -> CodeChange:
    """The `CodeChange` for one version against one base (evaluation uses this directly).
    `previous_manifest`: the base's registry metadata, for its install fingerprint (default:
    the base's own `package.json`, which is what the registry normally serves)."""
    ecosystem = Ecosystem(install_entries, load_entries, code_files)
    base = None
    if base_tree is not None:
        if previous_manifest is None:
            previous_manifest = read_manifest(base_tree.get("package.json")) or {}
        base = read(base_tree, cache, ecosystem, previous_manifest, load=False)
    return _change(
        snapshot,
        tree,
        read(tree, cache, ecosystem, snapshot.manifest),
        base,
        previous_version,
        build_commands,
        previous_manifest,
    )


def _with(
    candidate: Candidate, findings: tuple[Finding, ...], decision: StageDecision
) -> Candidate:
    return candidate.model_copy(
        update={
            "findings": candidate.findings + findings,
            "history": (*candidate.history, decision),
        }
    )


def _gated(candidate: Candidate, salt: bytes) -> Candidate:
    """`candidate` (with Stage 3's decision last) with gate 3's outcome on that decision."""
    *earlier, decision = candidate.history
    decision = recorded(decision, gate3(candidate), candidate, salt)
    return candidate.model_copy(update={"history": (*earlier, decision)})


def ast_run(
    run_dir: Path,
    files: Callable[[VersionSnapshot], Tree | Unavailable],
    cache: CapabilityCache,
    rules: Sequence[CodeRule],
    *,
    install_entries: InstallEntries | None = None,
    build_commands: BuildCommands | None = None,
    load_entries: LoadEntries | None = None,
    code_files: CodeFiles | None = None,
    workers: int = 8,
    salt: bytes = TEST_SALT,
    mode: FunnelMode = "shadow",
    links: LinkSink[Any] | None = None,
    progress: Callable[[], None] | None = None,
) -> tuple[PackageBatch, ...]:
    """Stage 3 over a run that Stage 2 has processed: reads `static.jsonl`, writes `ast.jsonl`
    (the same batches in the same order, with Stage 3 findings and decisions, gate 3's
    included). `files` must be thread-safe; parsers are per thread. `salt`: the audit
    draw's. `mode`: the funnel's (enforce: only what gate 2 or an audit let through is
    analysed, `analyse_batch`). `links`: the link store's writer (`analyse_batch`).
    `progress` is called as each batch, in order, is done."""
    lines = [line for line in (run_dir / "static.jsonl").read_bytes().splitlines() if line]
    batches = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for batch in pool.map(
            lambda line: analyse_batch(
                PackageBatch.load_json(line),
                files,
                cache,
                rules,
                install_entries=install_entries,
                build_commands=build_commands,
                load_entries=load_entries,
                code_files=code_files,
                salt=salt,
                mode=mode,
                links=links,
            ),
            lines,
        ):
            batches.append(batch)
            if progress is not None:
                progress()
    write_jsonl(run_dir / "ast.jsonl", batches)
    return tuple(batches)


# --- Stage 3 in worker processes (decision 0041) ------------------------------------------------
# Batches are independent (each loads its own base and previous releases; the capability cache
# is pure and shared through SQLite), so they can be analysed in other processes: threads share
# one interpreter lock, and the tick's Stage 3 used one of the VM's two cores.
#
# A worker process is replaced after this many batches, so the memory a large batch left
# fragmented in it is given back (as Stage 4's `repo.COMPARISONS_PER_WORKER`).
BATCHES_PER_WORKER: Final = 200
# Batches handed out ahead per worker process: while the batch next in order is analysed, at
# most `processes * AHEAD_PER_WORKER` batches are out (analysed, waiting or done), so the
# results that finish out of order and wait for it are bounded. Generous, because a window full
# of finished results behind one slow batch (a minute for a large bundle) idles the other
# workers; a waiting result is one analysed `PackageBatch`, which the parent keeps anyway, and a
# worker holds one batch's files whatever the window.
AHEAD_PER_WORKER: Final = 64


@dataclass(frozen=True)
class BatchWorker:
    """What one worker process analyses batches with: `analyse` (one batch, as
    `analyse_batch` with the stage's files, cache, rules and wiring), its own link sink (None:
    no link store), and `close`, called when the process exits."""

    analyse: Callable[[PackageBatch], PackageBatch]
    links: CollectingLinkSink[Any] | None = None
    close: Callable[[], None] | None = None


# Called once in each worker process to make its `BatchWorker`; must pickle (module-level
# classes and functions, plain data), so each worker opens its own fetcher and cache.
WorkerSetup = Callable[[], BatchWorker]

_worker: BatchWorker | None = None  # this process's, in a Stage 3 worker process


def _start_worker(setup: WorkerSetup) -> None:
    global _worker  # one worker per process, made once when it starts
    _worker = setup()
    if _worker.close is not None:
        atexit.register(_worker.close)


# The prefix of the directory in a run's directory that a run's answers pass through.
ANSWERS_PREFIX: Final = ".ast-answers-"


def remove_answers(run_dir: Path) -> None:
    """Delete the answers a killed Stage 3 left in `run_dir`. Not while one is running."""
    for left in run_dir.glob(ANSWERS_PREFIX + "*"):
        shutil.rmtree(left, ignore_errors=True)


def _analyse_in_worker(answers: str, item: tuple[int, bytes]) -> str:
    """One batch (its index and `static.jsonl` line) in a worker process: the batch analysed
    and the link records analysing it made, or the error it raised (with its traceback as a
    note), pickled to a file of its own in `answers`; returns the file's name.

    The answer goes through a file and not the pool's result pipe (review of decision 0041):
    a worker killed while it wrote a pickled batch into the pipe left half a message there,
    and the pool's reader waited for the rest forever, since the parent and the other workers
    keep the pipe's write end open (and the dead worker held its write lock). A file's name
    is a message a pipe takes in one write or not at all (`select.PIPE_BUF`), so the pool sees
    such a death as it sees any other: `BrokenProcessPool`."""
    worker = _worker
    if worker is None:
        raise RuntimeError("not a Stage 3 worker process")
    index, line = item
    answer: object
    try:
        batch = worker.analyse(PackageBatch.load_json(line))
        answer = (batch, worker.links.taken() if worker.links is not None else [])
    except Exception as exc:  # raised again in the parent (`_answer`), with its type
        exc.add_note("".join(traceback.format_exception(exc)).rstrip())
        answer = exc
    name = f"{index}.pickle"
    with open(Path(answers) / name, "wb") as out:
        try:
            pickle.dump(answer, out, protocol=pickle.HIGHEST_PROTOCOL)
        except Exception:
            if not isinstance(answer, Exception):
                raise
            raise RuntimeError(f"{type(answer).__name__}: {str(answer)[:500]}") from None
    return name


def _answer(answers: Path, name: str) -> tuple[PackageBatch, list[Any]]:
    """A worker's answer (`_analyse_in_worker`), read once and removed; its error raised."""
    path = answers / name
    with open(path, "rb") as given:
        answer = pickle.load(given)  # noqa: S301 - written by this run's own worker
    path.unlink()
    if isinstance(answer, BaseException):
        raise answer
    batch, records = answer
    return batch, records


class WorkerDiedError(ProcessDiedError):
    """A Stage 3 worker process ended without answering (killed by a signal or the OOM killer,
    or it could not start). The stage fails as a whole and writes nothing, as when the tick's
    own process is killed: the run resumes from Stage 3 on a later tick. Neither a
    `FetchError` nor a `DiskSpaceError`: no package's failure, and no full disk."""


def in_order[T, R](
    pool: Executor, call: Callable[[T], R], items: Iterable[T], ahead: int
) -> Generator[R]:
    """`pool.map(call, items)`, in order, with at most `ahead` items handed out and not yet
    yielded (`pool.map` hands out every item at once): the results that finish before the one
    next in order wait for it, and there are never more than `ahead` of them. The first
    exception in order propagates; the items not yet started are cancelled."""
    if ahead < 1:
        raise ValueError("ahead must be at least 1")
    pending: deque[Future[R]] = deque()
    try:
        for item in items:
            pending.append(pool.submit(call, item))
            if len(pending) >= ahead:
                yield pending.popleft().result()
        while pending:
            yield pending.popleft().result()
    finally:
        for future in pending:
            future.cancel()


def worker_pool(processes: int, setup: WorkerSetup) -> ProcessPoolExecutor:
    """`processes` Stage 3 worker processes, each made by `setup`. `forkserver`, not `fork`:
    the tick's process has threads running (as Stage 4's `repo.compare_pool`)."""
    return ProcessPoolExecutor(
        max_workers=processes,
        mp_context=multiprocessing.get_context("forkserver"),
        initializer=_start_worker,
        initargs=(setup,),
        max_tasks_per_child=BATCHES_PER_WORKER,
    )


def ast_run_in_processes(
    run_dir: Path,
    setup: WorkerSetup,
    processes: int,
    *,
    links: CollectingLinkSink[Any] | None = None,
    progress: Callable[[], None] | None = None,
) -> tuple[PackageBatch, ...]:
    """`ast_run` with the batches analysed in `processes` worker processes (decision 0041),
    each made by `setup` and analysing one batch at a time. The output is the same: the same
    batches in the same order in `ast.jsonl` (results are taken in input order, `in_order`), and
    the same records in `links` (each worker's, added after each of its batches). A worker
    holds only the batch it analyses; the parent holds the results, as `ast_run` does.

    Errors are `ast_run`'s: what `analyse_batch` lets through (`DiskSpaceError`, `FetchError`)
    is raised here as it was raised there, and nothing is written. A worker process that dies
    is `WorkerDiedError`, also while it answers (`_analyse_in_worker`); nothing is written
    either. Answers pass through a directory in `run_dir` (`ANSWERS_PREFIX`), removed when the
    stage ends, and by `remove_answers` if it was killed."""
    if processes < 1:
        raise ValueError("processes must be at least 1")
    lines = [line for line in (run_dir / "static.jsonl").read_bytes().splitlines() if line]
    batches: list[PackageBatch] = []
    remove_answers(run_dir)  # a killed tick's
    with tempfile.TemporaryDirectory(prefix=ANSWERS_PREFIX, dir=run_dir) as directory:
        answers = Path(directory)
        pool = worker_pool(processes, setup)
        try:
            with closing(
                in_order(
                    pool,
                    partial(_analyse_in_worker, directory),
                    enumerate(lines),
                    processes * AHEAD_PER_WORKER,
                )
            ) as names:
                for name in names:
                    batch, records = _answer(answers, name)
                    batches.append(batch)
                    if links is not None and records:
                        links.extend(records)
                    if progress is not None:
                        progress()
        except BrokenProcessPool as exc:
            raise WorkerDiedError(
                f"a Stage 3 worker process died ({exc}); {len(batches)} of {len(lines)} "
                "batches were analysed, nothing was written"
            ) from exc
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
    write_jsonl(run_dir / "ast.jsonl", batches)
    return tuple(batches)


@dataclass(frozen=True)
class DataDirWorker:
    """`record_ast`'s `WorkerSetup`. In each worker: a fetcher on the data directory's blob
    store and immutable index with a default client of its own (a client can't cross a process
    boundary: `record_ast` keeps a given one in its threads), the data directory's capability
    cache (SQLite in WAL mode, shared by processes, `util.sqlite_cache`), the stage's rules and
    wiring, and a link sink made by `links` (the parent's sink's type). `client`: makes each
    worker's client instead (a module-level function; an offline comparison's refusing one)."""

    root: Path
    factory: EcosystemFactory
    rules: tuple[CodeRule, ...]
    salt: bytes
    mode: FunnelMode = "shadow"
    install_entries: InstallEntries | None = None
    build_commands: BuildCommands | None = None
    load_entries: LoadEntries | None = None
    code_files: CodeFiles | None = None
    links: Callable[[], CollectingLinkSink[Any]] | None = None
    client: Callable[[], httpx.Client] | None = None
    wide: frozenset[str] = frozenset()  # `static.recorded_wide` (decision 0043)

    def __call__(self) -> BatchWorker:
        data = DataDir(self.root)
        fetcher = HttpFetcher(
            store=data.blobs,
            snapshot=Snapshot(),
            mode=FetchMode.RECORD,
            immutable_index=data.immutable_index,
            client=self.client() if self.client is not None else None,
        )
        cache = CapabilityCache(data.cache_db(STAGE_ID))
        links = self.links() if self.links is not None else None

        def close() -> None:
            cache.close()
            fetcher.close()

        analyse = partial(
            analyse_batch,
            trees=ArtifactFiles(self.factory(fetcher), wide=self.wide),
            cache=cache,
            rules=self.rules,
            install_entries=self.install_entries,
            build_commands=self.build_commands,
            load_entries=self.load_entries,
            code_files=self.code_files,
            salt=self.salt,
            mode=self.mode,
            links=links,
        )
        return BatchWorker(analyse=analyse, links=links, close=close)


def record_ast(
    data: DataDir,
    run_id: str,
    factory: EcosystemFactory,
    rules: Sequence[CodeRule],
    *,
    install_entries: InstallEntries | None = None,
    build_commands: BuildCommands | None = None,
    load_entries: LoadEntries | None = None,
    code_files: CodeFiles | None = None,
    workers: int = 8,
    client: httpx.Client | None = None,
    mode: FunnelMode = "shadow",
    links: LinkSink[Any] | None = None,
    processes: int = 1,
    progress: Callable[[], None] | None = None,
) -> tuple[PackageBatch, ...]:
    """Stage 3 on a run Stage 2 has processed (`mode`: the funnel's, `ast_run`; `links`: the
    link store's writer, which the caller empties into the store). Tarballs come
    from the blob store through the immutable index (Stage 2 fetched and recorded them);
    anything not there is fetched but not recorded, since Stage 2's snapshot is what retention
    keeps. `progress` is called as each batch, in order, is done. The caller holds the lock.

    `processes` above 1 (decision 0041; `collect --stage3-processes`): the batches are analysed
    in that many worker processes (`ast_run_in_processes`, `DataDirWorker`), one batch at a time
    each, instead of `workers` threads; the output is the same. Only with the default client
    (`client` None) and a `links` that is a `CollectingLinkSink` (or none): a given client (a
    test's mock, an offline re-score's refusing one) can't be handed to another process, so
    with one the stage runs in threads as before."""
    if processes > 1 and client is None:
        if links is not None and not isinstance(links, CollectingLinkSink):
            raise TypeError("Stage 3 in worker processes needs a CollectingLinkSink")
        setup = DataDirWorker(
            root=data.root,
            factory=factory,
            rules=tuple(rules),
            salt=data.audit_salt(),
            mode=mode,
            install_entries=install_entries,
            build_commands=build_commands,
            load_entries=load_entries,
            code_files=code_files,
            links=type(links) if links is not None else None,
            wide=recorded_wide(data.run_dir(run_id)),
        )
        return ast_run_in_processes(
            data.run_dir(run_id), setup, processes, links=links, progress=progress
        )
    fetcher = HttpFetcher(
        store=data.blobs,
        snapshot=Snapshot(),
        mode=FetchMode.RECORD,
        immutable_index=data.immutable_index,
        client=client,
    )
    cache = CapabilityCache(data.cache_db(STAGE_ID))
    try:
        return ast_run(
            data.run_dir(run_id),
            ArtifactFiles(factory(fetcher), wide=recorded_wide(data.run_dir(run_id))),
            cache,
            rules,
            install_entries=install_entries,
            build_commands=build_commands,
            load_entries=load_entries,
            code_files=code_files,
            workers=workers,
            salt=data.audit_salt(),
            mode=mode,
            links=links,
            progress=progress,
        )
    finally:
        cache.close()
        fetcher.close()
