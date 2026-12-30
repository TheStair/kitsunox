"""Stage 2: static heuristics over the file contents a package batch adds.

See `docs/stages/static.md`. For a `PackageBatch`, every file content (by SHA-256) that is in
some version but not in the base is analysed once, through a content-addressed cache, and its
findings are attributed to the first version that contained it.

A changed file is matched whole, so its old matches would fire again on every release (a
Telegram bot's `api.telegram.org/bot` in every version of the bot). A match the base version's
file at the same path already had (same rule, same explanation up to numbers) is LOW, weight 1,
and says so; a bundler's content-hashed chunk (`registry-BX6j2lnF.mjs`) is compared with the
base's chunks of the same name (`BaseFiles`); a match only in a file that never runs
(documentation, type declarations, source maps, tests) is LOW too (`_demoted`; until
2026-10-30 only `exfil-endpoint`, then every rule: `@atairo/qixi` was MEDIUM for an IP in a
bundled dependency's README).
Nothing is dropped: the evidence stays for the reviewer and for scoring with other signals.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import (
    Callable,
    Collection,
    Container,
    Iterable,
    Iterator,
    Mapping,
    Sequence,
)
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from functools import partial
from pathlib import Path
from typing import Any, Final, Literal

import httpx

from kitsunox.core.guard import (
    PASS_THROUGH,
    STATIC_UNANALYSED,
    UNANALYSED_TITLE,
    UNANALYSED_VERSION,
    UNANALYSED_WEIGHT,
    error_text,
    guarded,
    unanalysed,
)
from kitsunox.core.interfaces import Ecosystem, PartialArtifacts
from kitsunox.core.models import (
    Candidate,
    Change,
    Finding,
    PackageBatch,
    Record,
    Severity,
    StageDecision,
    VersionSnapshot,
)
from kitsunox.core.rules import ArtifactRule, FileMatch, FileRule, rules_fingerprint
from kitsunox.core.run import STATIC_SNAPSHOT, DataDir, EcosystemFactory
from kitsunox.ecosystems.npm.rules.artifact import RULES as NPM_ARTIFACT_RULES
from kitsunox.ecosystems.npm.rules.metadata import has_install_hook
from kitsunox.lang.effects import IMPORTABLE, UnnamedLoad, unnamed_load
from kitsunox.rules.disguised import CLAIMS
from kitsunox.rules.embedded import passive_binary
from kitsunox.rules.encoded import VOLUME_TIERS, EncodedBlob
from kitsunox.rules.invisible import InvisibleUnicode
from kitsunox.rules.partial import omitted_files, partial_summary
from kitsunox.rules.self_publish import SelfPublish
from kitsunox.rules.signatures import KnownSignature
from kitsunox.rules.static import (
    CONTEXT_NOTES,
    RULES,
    ChannelFollow,
    ChannelTagging,
    HardcodedIp,
    NulInSource,
    OversizedSource,
    ShellStartup,
)
from kitsunox.stages.funnel import (
    TEST_SALT,
    CodeDiff,
    CodeFacts,
    code_diff,
    code_facts,
    gate2_diff,
    recorded,
    route_code,
)
from kitsunox.stages.ingest import write_jsonl
from kitsunox.stages.triage import FirstRelease, KnownRoute, at_least
from kitsunox.util import jsonsafe
from kitsunox.util.archive import KeepPolicy, OmittedFile
from kitsunox.util.binary import SOURCE_EXTENSIONS, looks_binary, source_file, text_named
from kitsunox.util.binary import extension as file_extension
from kitsunox.util.excerpt import Excerpt, excerpt_of
from kitsunox.util.hashing import sha256_hex
from kitsunox.util.http import FetchError, FetchMode, HttpFetcher, Snapshot, TransientFetchError
from kitsunox.util.shipped import CODE_EXTENSIONS, non_executing
from kitsunox.util.sqlite_cache import SqliteCache

STAGE_ID: Final = "static"
# 16 MB, not 2: the Shai-Hulud payload (`bun_environment.js`) is ~10 MB, and 698 of 965
# first-release compromised samples added a file over 2 MB (2026-10-27). A larger file is read
# in its first and last 2 MiB (step 4 W6, `analyse`, `static.oversized-source`).
MAX_FILE_BYTES: Final = 16 * 1024 * 1024
MAX_ARTIFACT_BYTES: Final = MAX_FILE_BYTES
# A version that declares an install hook is read up to 32 MB declared: the hook runs on every
# `npm install`, and the worm's follow-ons carry a ~10 MB payload in an otherwise large package
# (2026-11-08, `vm-day1`: 97 of 481 malicious shape-A follow-ons were over 16 MB, all hooked and
# all flagged by Stage 2 when read; 44 of them are at most 32 MB). Live, about 339 more versions
# and 2.5 to 4.8 GB of tarballs a day (docs/proposals/stage2-routing-recall.md).
MAX_HOOK_ARTIFACT_BYTES: Final = 2 * MAX_ARTIFACT_BYTES
# Over that, a version with an install hook is read partially, up to 1 GiB declared (decision
# 0021, `ArtifactFiles`): streamed once, its text and code kept, its binaries only listed. On
# 2026-11-11..13, 1,408 of the 1,411 hooked versions over 32 MB that Stage 2 skipped were at most
# 512 MB, the other 3 were 659 MB.
MAX_PARTIAL_ARTIFACT_BYTES: Final = 1 << 30
# A version without an install hook over the 16 MB cap is read partially too, up to 32 MiB
# declared (step 4 W6, decision 0021 addendum): streamed once, its text and code kept, its
# binaries only listed. Until then it was not read at all (a `size-cap` exit), so a package
# padded past 16 MB hid its code from Stages 2 and 3 (21 DataDog misses are 21-189 MB without
# a hook). Coordinator decision (2026-12-18): 32 MiB, not 64, to protect the tick budget
# (about 55 GB a day declared instead of 137); the owner can raise it. Measured on 37 live
# runs: 2,356 versions and 56.5 GB declared a day, about 19 GB of it downloaded.
HOOKLESS_STREAM_MAX: Final = 32 * 1024 * 1024
# The wide read (step 4 M1, decision 0043): a hookless version of a package Stage 1 marks
# (`wide_reason`: a new or young package, or one a known route's condition holds for, whichever
# route gate 1 recorded) is read partially
# up to this, not `HOOKLESS_STREAM_MAX`: the smallest MiB that holds the four over-cap live
# misses of 2026-12-17..27 (`termtint` 1.0.2 at 142,986,604 bytes declared; `raster-svg`
# 86.4 MB, `@disjukr/execute` 69.7 MB, `social-dl` 65.6 MB).
WIDE_STREAM_MAX: Final = 137 * 1024 * 1024
# ... young: first released at most this long before the version (`@disjukr/execute@0.2.7` came
# 13.4 days after its first release).
WIDE_YOUNG_DAYS: Final = 14
# The gate-1 routes (`funnel.route_code` of Stage 1's reason) whose packages are read wide:
# a new package, and the known routes (decision 0042).
WIDE_ROUTES: Final = frozenset({"new", "labelled", "labelled-name", "labelled-account", "reported"})
# Where Stage 1 records the marked packages: `triage.json` (`intel.TRIAGE_INFO`), this key.
WIDE_INFO: Final = ("triage.json", "wide_reads")
# What a partial read keeps of all its text files, and of each (decision 0021). Until step 4
# W6 a text file over `MAX_FILE_BYTES` was not kept (`file`); now one is kept while it fits
# the budget, and `analyse` reads its first and last 2 MiB as for a version read whole.
PARTIAL_KEPT_BYTES: Final = 64 * 1024 * 1024
PARTIAL_FILE_BYTES: Final = PARTIAL_KEPT_BYTES
INSTALL_HOOK_BY_ECOSYSTEM: Final[dict[str, Callable[[Mapping[str, Any]], bool]]] = {
    "npm": has_install_hook
}
# Decision reasons for missing files, e.g. "files unavailable: ..." or "; base unavailable, will
# retry: ...". The retry form marks a network failure, which `collect` retries.
UNAVAILABLE: Final = "unavailable: "
WILL_RETRY: Final = "unavailable, will retry: "
# A partial read's note on the decision reason (decision 0021): "; partial read: 12 files
# (310.2 MB) not read".
PARTIAL_NOTE: Final = "; partial read: "
DEFAULT_THRESHOLD: Final = Severity.MEDIUM
ARTIFACT_RULES_BY_ECOSYSTEM: Final[dict[str, Sequence[ArtifactRule]]] = {"npm": NPM_ARTIFACT_RULES}

Tree = Mapping[str, bytes]
# What Stage 2 has of a new file: its bytes, or for a text file over `PARTIAL_FILE_BYTES` that a
# partial read did not keep, its first and last 2 MiB (decision 0048).
Content = bytes | Excerpt


class NewContent(Record):
    path: str
    sha256: str
    size: int
    first_version: str


class Unavailable(Record):
    """A version's files could not be read; `reason` says why (too large, fetch failed).
    `transient`: a network failure, so fetching again later may work."""

    reason: str
    transient: bool = False


def new_contents(
    base: Tree | None, versions: Iterable[tuple[str, Tree]]
) -> Iterator[tuple[NewContent, Content]]:
    """Contents in any version that the base does not have, each once, in version order (then
    path order). The first path and version a content appears under is the one reported.
    `versions` is consumed lazily, so only one version's files need to be in memory. A partial
    read's excerpts (`excerpted`) come after the version's files."""
    seen = {sha256_hex(content) for content in (base or {}).values()}
    seen |= {o.sha256 for o, _ in excerpted(base or {})}
    for version, tree in versions:
        for path in sorted(tree):
            content = tree[path]
            digest = sha256_hex(content)
            if digest in seen:
                continue
            seen.add(digest)
            yield (
                NewContent(path=path, sha256=digest, size=len(content), first_version=version),
                content,
            )
        for omitted, excerpt in excerpted(tree):
            if omitted.sha256 not in seen:
                seen.add(omitted.sha256)
                yield (
                    NewContent(
                        path=omitted.path,
                        sha256=omitted.sha256,
                        size=omitted.size,
                        first_version=version,
                    ),
                    excerpt,
                )


def excerpted(tree: Tree) -> Iterator[tuple[OmittedFile, Excerpt]]:
    """The files of a partially read `tree` that are there only by their first and last bytes
    (`OmittedFile.excerpt`, decision 0048), by path."""
    for omitted in omitted_files(tree):
        if omitted.excerpt is not None:
            yield omitted, omitted.excerpt


class TextReading:
    """How Stage 2 reads a file's text for its file rules, versioned like a rule so that a
    change to it changes the rule-set fingerprint (`ContentCache`, the ledger's `stage2`).
    2 (step 4 W3): a file is binary by a binary format's magic number or under 70% printable
    in its first 8 KB, not by one NUL byte; a source or script file is always read, its NUL
    bytes as spaces (`util.binary`).
    3 (step 4 W6): a file over `MAX_FILE_BYTES` is read in its first and last 2 MiB
    (`analyse`), no longer skipped.
    4 (fix loop F7, review of #6, R6-18): the last excerpt starts past a base64 run that
    crosses its start (`util.excerpt.run_end`).
    5 (decision 0048): a text file over a partial read's `PARTIAL_FILE_BYTES` is read the same
    way, from the excerpts its stream left; until then it was not read. A file under a text's
    name (an SVG, `util.binary.text_named`) is read however little of it is printable."""

    id: Final = "static.text-reading"
    version: Final = 5


TEXT_READING: Final = TextReading()


class ContentCache:
    """Rule results by content hash, per rule-set fingerprint, in one SQLite database
    (`util.sqlite_cache`, decision 0025); `path` None: nothing is cached. A pure-function cache:
    entries never need invalidating, because changing a rule or how text is read
    (`TEXT_READING`) changes the fingerprint (the row's scope). Thread-safe; a damaged or
    unavailable database is a miss, never an error.

    A content is cached as read as text: a binary file that isn't a source file (`source`
    False) is skipped before the cache is asked, so the same bytes under a `.js` name are
    still read."""

    def __init__(
        self,
        path: Path | None,
        rules: Sequence[FileRule],
        *,
        clock: Callable[[], float] = time.time,
        apart: Callable[[bytes], tuple[FileMatch, ...]] | None = None,
    ) -> None:
        """`apart`: gives `analyse(content, rules, source=True)` of a whole file from somewhere
        else (`stages.rule_workers`)."""
        self.rules = rules
        self.apart = apart
        self.fingerprint = rules_fingerprint([*rules, TEXT_READING])
        self.store = SqliteCache(path, self.fingerprint, clock=clock) if path else None

    def matches(
        self, digest: str, content: Content, *, source: bool = False
    ) -> tuple[FileMatch, ...]:
        """The file rules' matches of `content` (SHA-256 `digest`). `source`: the file goes by
        a source's or a text's name (`util.binary.text_named`), read as text even when binary. A
        file held as an `Excerpt` gives the matches the whole file would (`digest`: the
        whole file's), so both share a cache entry."""
        if not source and _skipped(content):
            return ()
        cached = self.store.get(digest) if self.store is not None else None
        if cached is not None:
            try:
                return tuple(FileMatch.model_validate(m) for m in json.loads(cached))
            except ValueError, TypeError:
                pass  # a damaged entry is a miss: recompute and overwrite it
        if self.apart is not None and isinstance(content, bytes):
            result = self.apart(content)
        else:
            result = analyse(content, self.rules, source=True)
        # A rule that raised (`unanalysed_match`) is tried again next time, not cached.
        if self.store is not None and not any(m.rule_id == STATIC_UNANALYSED for m in result):
            self.store.put(digest, json.dumps([m.model_dump(mode="json") for m in result]).encode())
        return result

    def close(self) -> None:
        if self.store is not None:
            self.store.close()


# `NON_EXECUTING`, `DOC_NAMES`, `CODE_EXTENSIONS` and `non_executing` (the files npm ships that
# never run) are in `util.shipped` since step 4 W19, shared with `static.html-redirector`.


class FileDemotion:
    """How Stage 2 lowers a match in a file that doesn't run (`_demoted`), versioned like a
    rule so that a change shows in the ledger's `stage2` fingerprint. Not in `ContentCache`'s:
    the cache holds matches before they are lowered.
    2 (step 4 W4): a documentation name counts only for a file that isn't code
    (`non_executing`), and nothing is lowered as documentation, a test or data when the
    package loads code it doesn't name (`LoadedFiles.unnamed`).
    3 (step 4 W5): the files the package names to run are read with escapes decoded
    (`lang.fold.fold_string`, through `lang.javascript.local_paths`): `require("./\\x70ayload")`
    names `./payload`.
    4 (step 4 W6): a file over `MAX_FILE_BYTES` that the install hooks or entry points load
    by name counts as loaded, though the followers skip it for its size (`_npm_loaded`).
    5 (step 4 W9): `static.encoded-blob` by the file's path (`_encoded_by_path`): nothing in a
    file whose encoded text its path explains (`EXPLAINED_PATHS`), code encoded in a
    `package.json` raised to MEDIUM, volume in a documentation or test path under a name that
    is neither code nor plain data raised to MEDIUM (E3) and never lowered as documentation.
    6 (fix loop F7, review of #6, R6-21): glTF models and Jest snapshots are plain data for
    E3 (`PLAIN_EXTENSIONS`).
    7 (decision 0048): a program in an image, or encrypted data in an SVG's `<metadata>`
    (`static.encoded-blob` v8), is not lowered as documentation or a test."""

    id: Final = "static.file-demotion"
    version: Final = 7


FILE_DEMOTION: Final = FileDemotion()
# Round 5 (L): files named as tests, stories or mocks, which a test runner or Storybook loads,
# never `npm install` or `require`: `chatPorts.test.ts`, `MultiHostDesign.stories.tsx`,
# `alb_api_proxy.test.js`, `__mocks__/`, `test_x.py`, `x_test.go`. A test directory is in
# `NON_EXECUTING` already. Either way a file the package's install hooks or entry points load
# (`LoadedFiles`) is never taken for one: attackers put payloads in `test/` and run them. Nor
# is any file when the package loads code it doesn't name (step 4 W4, `LoadedFiles.unnamed`).
TEST_FILES: Final = re.compile(
    r"(?:^|/)[^/]+[._-](?:test|spec)\.[cm]?[jt]sx?$"
    r"|(?:^|/)[^/]+\.(?:stories|story)\.[cm]?[jt]sx?$"
    r"|(?:^|/)(?:__mocks__|__fixtures__|__snapshots__)/"
    r"|(?:^|/)test_[^/]+\.py$|(?:^|/)[^/]+_test\.(?:py|go)$",
    re.IGNORECASE,
)
_NUMBER: Final = re.compile(r"[0-9]+")
PREVIOUS_NOTE: Final = " Also in the previous version's file: not new in this release."
ELSEWHERE_NOTE: Final = " Also in another of the previous version's files: not new in this release."
DOCS_NOTE: Final = " Only in a file that doesn't run (documentation, types, a source map or tests)."
TEST_NOTE: Final = (
    " Only in a test file (`*.test.js`, `*.spec.ts`, a story, a mock), which neither the"
    " install hooks nor the entry points load."
)
UNNAMED_NOTE: Final = (
    " Not lowered as documentation, a test or data: the package loads code it doesn't name"
    " ({where}), so this file may run."
)
# `static.hardcoded-ip` v3 (F4b): files that hold data, not code that runs: markup and tables,
# lockfiles, notices, tests named `*.test.js` / `*.spec.ts` (NON_EXECUTING has `.txt` and test
# directories). `.json` and `.yml` are not here: an app loads its config from them
# (`dsh-model-pipeline@0.10.4`'s undisclosed LLM provider IP). See `_metadata_url` for
# `package.json`.
IP_DATA_FILES: Final = re.compile(
    r"\.(?:html?|xml|csv|tsv|svg|lock|txt)$"
    r"|(?:^|/)(?:NOTICE|NOTICES|THIRD_PARTY_NOTICES|AUTHORS)[^/]*$"
    r"|[._-](?:test|spec)\.[cm]?[jt]sx?$",
    re.IGNORECASE,
)
IP_DATA_NOTE: Final = " Only in a file that holds data or tests, not code that runs."
IP_METADATA_NOTE: Final = " The package's own repository, homepage or bugs URL."
_JSON_URL_LINE: Final = re.compile(
    r'\s*"(?:url|repository|homepage|bugs)"\s*:\s*"([^"\\]*)"\s*,?\s*'
)


def _metadata_url(manifest: bytes, line: int) -> bool:
    """Line `line` of `manifest` (a `package.json`) is one `"url"`, `"repository"`,
    `"homepage"` or `"bugs"` entry whose value is the package's `repository`, `homepage` or
    `bugs` URL, and no script uses it: metadata npm shows, not something that runs. A hook's
    command stays a finding."""
    lines = manifest.split(b"\n")
    if not 0 < line <= len(lines):
        return False
    entry = _JSON_URL_LINE.fullmatch(lines[line - 1].decode("utf-8", "replace"))
    try:
        parsed = jsonsafe.loads(manifest)
    except ValueError:
        return False
    if entry is None or not isinstance(parsed, dict):
        return False
    urls = set()
    for field in ("repository", "homepage", "bugs"):
        value = parsed.get(field)
        urls.add(value.get("url") if isinstance(value, dict) else value)
    scripts = parsed.get("scripts")
    commands = scripts.values() if isinstance(scripts, dict) else ()
    url = entry.group(1)
    return url in urls and not any(isinstance(c, str) and url in c for c in commands)


def _key(match: FileMatch) -> tuple[str, str]:
    """A match's identity across versions: its rule and explanation, numbers aside (`3235
    obfuscator-style identifiers` and `3301 ...` are the same finding), and without a note
    that depends on the rest of the file (`CONTEXT_NOTES`, round 4): the previous version's
    quiet notifier file and this version's collecting one hold the same Telegram URL."""
    explanation = match.explanation
    for note in CONTEXT_NOTES:
        explanation = explanation.replace(note, "")
    return (match.rule_id, _NUMBER.sub("#", explanation))


# Never "not new": a known family's payload in the previous version too is still the payload,
# and a fork that auto-follows WhatsApp channels does so in every release, each one unwanted
# under the owner's policy (2026-11-08: the live miss `@sakataa/baileys@2.0.0` changed the file,
# but its base already followed, so it was reported only with this). A fork that tags the
# user's messages with its channel (`static.channel-tagging`, 2026-11-09) does so in every
# release too.
# A rule that failed on a file (`static.unanalysed`, fix loop F1) did so on new content (file
# rules read only what the previous release didn't ship): its fixed text is no previous match.
ALWAYS_NEW: Final = frozenset(
    {KnownSignature.id, ChannelFollow.id, ChannelTagging.id, STATIC_UNANALYSED}
)
# The same for one form of a rule: `static.shell-startup`'s `inject` (v2, round 11 P3,
# `docs/proposals/gap-fixes-round11-N2.md`). Code that plants a sourced file or a command prompt
# in the user's shell start-up files does so on every release that ships it (`@atedone/
# workspace-context` 0.0.19-0.0.25 changed `lib/sync.js` each time but kept the match, so only
# 0.0.12 and 0.0.18 were reported). The `hook` form is left out: a hook command line is install
# code, which `npm.install-persistence` (Stage 3) reads when it is new or changed (v8, step 4
# W12); the previous release's hook line is not new.
ALWAYS_NEW_FORMS: Final = frozenset({(ShellStartup.id, "inject")})


def always_new(match: FileMatch) -> bool:
    """Whether `match` is never demoted as "not new" (`ALWAYS_NEW`, `ALWAYS_NEW_FORMS`)."""
    if match.rule_id in ALWAYS_NEW:
        return True
    return match.rule_id == ShellStartup.id and (
        (match.rule_id, ShellStartup.form(match.explanation)) in ALWAYS_NEW_FORMS
    )


def _demoted(
    match: FileMatch,
    path: str,
    before: frozenset[tuple[str, str]],
    previous_note: str = PREVIOUS_NOTE,
    content: bytes = b"",
    loaded: Container[str] = frozenset(),
) -> FileMatch:
    """`match` made LOW with a note when it is not new or is in a file that doesn't run.
    `loaded`: the files that may run (`LoadedFiles`: what the version's install hooks and entry
    points load, and every file when the package loads code it doesn't name), which never
    count as documentation, tests or data. A match kept only for the latter says so."""
    if match.severity in (Severity.INFO, Severity.LOW):
        return match
    doc = non_executing(path)
    ip_data = match.rule_id == HardcodedIp.id and IP_DATA_FILES.search(path) is not None
    test = TEST_FILES.search(path) is not None
    if EncodedBlob.kept_in_docs(match) or match.rule_id == STATIC_UNANALYSED:
        # E3 is about exactly that place (`_encoded_by_path`), what an image carries is run by
        # other code, and a file that made a rule fail was crafted, whatever its name
        doc = test = False
    if _key(match) in before and not always_new(match):
        note = previous_note
    elif doc and path not in loaded:
        note = DOCS_NOTE
    elif ip_data and path not in loaded:
        note = IP_DATA_NOTE
    elif (
        match.rule_id == HardcodedIp.id
        and path == "package.json"
        and _metadata_url(content, match.line)
    ):
        note = IP_METADATA_NOTE
    elif test and path not in loaded:
        note = TEST_NOTE
    else:
        if (
            (doc or ip_data or test)
            and isinstance(loaded, LoadedFiles)
            and not loaded.named(path)
            and (where := loaded.unnamed(path)) is not None
        ):
            return match.model_copy(
                update={"explanation": match.explanation + UNNAMED_NOTE.format(where=where)}
            )
        return match
    return match.model_copy(
        update={
            "severity": Severity.LOW,
            "weight": min(match.weight, 1.0),
            "explanation": match.explanation + note,
        }
    )


# A bundler's content hash before the extension: `-BX6j2lnF.mjs` (Vite, Rollup), `.3f2a9b1c.js`
# (webpack). It has a digit, so a word (`-registry.js`) is not taken for one.
_HASHED: Final = re.compile(r"[-.](?=[A-Za-z_]*[0-9])[A-Za-z0-9_]{8,20}(\.(?:m?js|cjs))$")
# Vite's 8-character base64url hash, which may have no digit and may contain `-` or `_`
# (`settings-panel-Bkki_GMk.js`, `-CnQC9-zc.js`): taken for one when it doesn't read as a word.
_VITE_HASH: Final = re.compile(r"-([A-Za-z0-9_-]{8})(\.(?:m?js|cjs))$")


def unhashed(path: str) -> str | None:
    """`path` without its content hash (`dist/a-BX6j2lnF.mjs` -> `dist/a.mjs`), or None."""
    if match := _HASHED.search(path):
        return path[: match.start()] + match.group(1)
    if (match := _VITE_HASH.search(path)) and _random_looking(match.group(1)):
        return path[: match.start()] + match.group(2)
    return None


def _random_looking(text: str) -> bool:
    """Not a word: it has a digit, `_` or `-`, or upper case past the first letter
    (`DPGhQMPB`, not `registry` or `Markdown`)."""
    return any(c.isdigit() or c in "_-" for c in text) or any(c.isupper() for c in text[1:])


class BaseFiles:
    """The base version's files a new file is compared with: the one at the same path, or for a
    content-hashed chunk, which gets a new name whenever its content changes, the base's chunks
    of the same name without the hash (`@camstack/addon-post-analysis` 1.2.654: a comment naming
    `*.trycloudflare.com` was HIGH again on every release). Every base chunk of that name counts,
    and what they matched is worked out once per name: esbuild calls all its chunks
    `chunk-<HASH>.js`, and the first four of them rarely held the match (`@wirecat/*` CLIs'
    bundled ngrok region table, HIGH in each release, 2026-10-31)."""

    def __init__(self, tree: Tree | None) -> None:
        self.tree: Tree = tree or {}
        self.excerpts = {o.path: (o.sha256, excerpt) for o, excerpt in excerpted(self.tree)}
        self._by_name: dict[str, list[str]] | None = None
        self._keys: dict[tuple[str, str], frozenset[tuple[str, str]]] = {}
        self._anywhere: frozenset[tuple[str, str]] | None = None

    def counterparts(self, path: str) -> list[bytes]:
        return [self.tree[p] for p in self._counterpart_paths(path)]

    def _counterpart_paths(self, path: str) -> list[str]:
        if path in self.tree:
            return [path]
        name = unhashed(path)
        if name is None:
            return []
        if self._by_name is None:
            self._by_name = {}
            for other in sorted(self.tree):
                if (other_name := unhashed(other)) is not None:
                    self._by_name.setdefault(other_name, []).append(other)
        return list(self._by_name.get(name, ()))

    def keys(self, path: str, cache: ContentCache) -> frozenset[tuple[str, str]]:
        """What `path`'s counterparts matched (nothing if it has none), once per chunk name. A
        base file held only as an excerpt (decision 0048) is its path's counterpart."""
        if path in self.excerpts:
            digest, excerpt = self.excerpts[path]
            source, text = source_file(path), text_named(path, excerpt.first)
            found = _scoped(cache.matches(digest, excerpt, source=text), path, source)
            return frozenset(_key(m) for m in found)
        name = None if path in self.tree else unhashed(path)
        if path not in self.tree and name is None:
            return frozenset()
        memo = ("path", path) if name is None else ("name", name)
        if memo not in self._keys:
            self._keys[memo] = frozenset(
                _key(m)
                for other in self._counterpart_paths(path)
                for m in _path_matches(cache, other, self.tree[other])
            )
        return self._keys[memo]

    def anywhere(self, cache: ContentCache) -> frozenset[tuple[str, str]]:
        """What any of the base's code files matched (not documentation, types, source maps or
        tests), worked out once. For a new file with no counterpart: a chunk renamed in a way
        `unhashed` can't see (`chunk-eevqxagd.js`, `main-Zlzlhfga.js`), code moved to a new
        path or a versioned directory (`framework/v0.7.7/`)."""
        if self._anywhere is None:
            self._anywhere = frozenset(
                _key(m)
                for path, content in sorted(self.tree.items())
                if not non_executing(path)
                for m in _path_matches(cache, path, content)
            )
        return self._anywhere


def _path_matches(cache: ContentCache, path: str, content: bytes) -> tuple[FileMatch, ...]:
    """The file rules' matches of the file at `path`: read as text when its name is a source's
    or a text's (`util.binary.text_named`) or it doesn't look binary, and kept only where their
    rule applies (`_scoped`)."""
    source, text = source_file(path), text_named(path, content)
    return _scoped(cache.matches(sha256_hex(content), content, source=text), path, source)


def _scoped(matches: tuple[FileMatch, ...], path: str, source: bool) -> tuple[FileMatch, ...]:
    """`matches` without those of rules that don't apply to the file at `path` (`source`: it
    is a source or script file): `static.nul-in-source` is kept only for a source file, and
    `static.self-publish` and `static.invisible-unicode` only for a JavaScript or TypeScript one
    (`SelfPublish.EXTENSIONS`, step 4 W18; `InvisibleUnicode.EXTENSIONS`, W21b)."""
    drop = set()
    if not source:
        drop.add(NulInSource.id)
    extension = file_extension(path)
    if extension not in SelfPublish.EXTENSIONS:
        drop.add(SelfPublish.id)
    if extension not in InvisibleUnicode.EXTENSIONS:
        drop.add(InvisibleUnicode.id)
    if not any(m.rule_id in drop for m in matches):
        return matches
    return tuple(m for m in matches if m.rule_id not in drop)


def _base_keys(base: BaseFiles, path: str, cache: ContentCache) -> frozenset[tuple[str, str]]:
    """What the base version's counterparts of `path` matched (nothing if it had none)."""
    return base.keys(path, cache)


def content_matches(
    item: NewContent,
    content: Content,
    base: BaseFiles,
    cache: ContentCache,
    loaded: Container[str] = frozenset(),
) -> list[FileMatch]:
    """A new content's matches as Stage 2 reports them (`_demoted` against the base).
    `loaded`: what the version's install hooks and entry points load (`LoadedFiles`)."""
    source = source_file(item.path)
    text = text_named(item.path, content.first if isinstance(content, Excerpt) else content)
    matches = _scoped(cache.matches(item.sha256, content, source=text), item.path, source)
    matches = tuple(_oversized_loaded(m, item.path, loaded) for m in matches)
    matches = tuple(r for m in matches if (r := _encoded_by_path(m, item.path)) is not None)
    before = _base_keys(base, item.path, cache) if matches else frozenset()
    note = PREVIOUS_NOTE
    if any(m.severity not in (Severity.INFO, Severity.LOW) for m in matches) and not (
        item.path in base.tree or item.path in base.excerpts or base.counterparts(item.path)
    ):
        before, note = base.anywhere(cache), ELSEWHERE_NOTE
    manifest = b""
    if item.path == "package.json" and isinstance(content, bytes):
        manifest = content if _all_ips_shown(content, matches) else b""
    return [_demoted(m, item.path, before, note, manifest, loaded) for m in matches]


# A file's own data, not code that runs when loaded: `require("./x.json")` parses it.
DATA_EXTENSIONS: Final = SOURCE_EXTENSIONS - CODE_EXTENSIONS


def _oversized_loaded(match: FileMatch, path: str, loaded: Container[str]) -> FileMatch:
    """`static.oversized-source` raised to MEDIUM 3 for a file the version's install hooks or
    entry points load by name (`LoadedFiles.named`; step 4 W6), unless the file is JSON data;
    any other match as it is."""
    if match.rule_id != OversizedSource.id or file_extension(path) in DATA_EXTENSIONS:
        return match
    named = loaded.named(path) if isinstance(loaded, LoadedFiles) else path in loaded
    return OversizedSource.loaded(match) if named else match


# Step 4 W9: files whose encoded text their path explains (`static.encoded-blob` finds
# nothing in them): lockfiles (integrity hashes), TypeScript build info, SBOMs (hashes) and
# source maps (`docs/decisions/0034-encoded-volume.md`).
EXPLAINED_PATHS: Final = re.compile(
    r"(?:^|/)(?:package-lock|npm-shrinkwrap|yarn\.lock|pnpm-lock|bun\.lockb?$)"
    r"|\.tsbuildinfo|sbom|\.map$",
    re.IGNORECASE,
)
# Names E3 doesn't raise in a documentation or test path: code, markup and styles, and plain
# data (the prototype's measured sets, `scratch-step4/bypass-ideas/scripts/analyse.py`).
PLAIN_EXTENSIONS: Final = frozenset(
    {
        *("js", "cjs", "mjs", "jsx", "ts", "cts", "mts", "tsx", "json", "json5", "map"),
        *("html", "htm", "css", "scss", "less", "svg", "vue", "svelte", "astro"),
        *("hex", "jsonl", "ndjson", "csv", "tsv", "lock", "pem", "crt", "key", "txt", "md"),
        *("xml", "yml", "yaml", "graphql", "proto"),
        # Fix loop F7 (review of #6, R6-21): glTF models (JSON, embedded buffers of vertex
        # data, `examples/models/Duck.gltf`) and Jest snapshots (`__snapshots__/*.snap`).
        *("gltf", "snap"),
    }
)


def _encoded_by_path(match: FileMatch, path: str) -> FileMatch | None:
    """`static.encoded-blob` by the file's path (step 4 W9; any other match as it is): None in
    a file whose encoded text its path explains (`EXPLAINED_PATHS`); the INFO note that a
    segment decodes to code raised to MEDIUM in a `package.json` and dropped elsewhere; a volume
    of at least 10k unexplained characters raised to MEDIUM (E3) in a documentation or test
    path (`non_executing`) under a name that is neither code nor plain data
    (`PLAIN_EXTENSIONS`); since `static.encoded-blob` v7 the volume outside byte arrays and
    wrapped runs (`EncodedBlob.placed_volume`)."""
    if match.rule_id != EncodedBlob.id:
        return match
    if EXPLAINED_PATHS.search(path):
        return None
    if EncodedBlob.code(match):
        return EncodedBlob.in_manifest(match) if path.endswith("package.json") else None
    volume = EncodedBlob.placed_volume(match)  # v7: not byte arrays or wrapped runs
    if (
        volume is not None
        and volume >= VOLUME_TIERS[0]
        and non_executing(path)
        and file_extension(path) not in PLAIN_EXTENSIONS
    ):
        return EncodedBlob.placed(match)
    return match


def _npm_loaded(tree: Tree, install: Mapping[str, bytes] | None) -> Mapping[str, bytes]:
    """What npm's install hooks and entry points load (`install_sources`, `load_sources`),
    and the files over `MAX_FILE_BYTES` those load by a constant path: the followers skip a
    file over their size caps (`followed_files`), and such a file runs all the same (step 4
    W6, `static.oversized-source`)."""
    from kitsunox.ecosystems.npm.entry import load_sources
    from kitsunox.ecosystems.npm.install import followed_files, install_sources

    sources = install_sources(tree) if install is None else install
    loaded = {**sources, **load_sources(tree)}
    largest = max((len(tree[path]) for path in tree), default=0)
    if largest > MAX_FILE_BYTES:
        followed = followed_files(loaded, tree, depth=1, max_files=len(tree) + 1, max_bytes=largest)
        loaded |= {p: c for p, c in followed.items() if len(c) > MAX_FILE_BYTES}
    return loaded


def _npm_install(tree: Tree) -> Mapping[str, bytes]:
    from kitsunox.ecosystems.npm.install import install_sources

    return install_sources(tree)


def _npm_unnamed(tree: Tree, loaded: Mapping[str, bytes]) -> UnnamedLoad | None:
    """Where the package's JavaScript or TypeScript loads or builds code it doesn't name
    (`lang.effects.unnamed_load`), its `where` as `` `path` line N: code ``, or None: the
    first (by path) that may run any file, else the first computed `import(...)`. Read: what
    the install hooks and entry points load (with a hook's inline code), and every other code
    file that isn't itself documentation or a test (`bin` scripts, modules nothing names): a
    file that never runs loads nothing."""
    from kitsunox.lang.javascript import language_for

    files = dict(loaded)
    for path in tree:
        if path not in files and not non_executing(path) and not TEST_FILES.search(path):
            files[path] = tree[path]
    imported = None
    for path in sorted(files):
        language = language_for(path)
        found = unnamed_load(files[path], language) if language is not None else None
        if found is None:
            continue
        found = found._replace(where=f"`{path}` {found.where}")
        if found.any_file:
            return found
        imported = imported or found
    return imported


LOADED_BY_ECOSYSTEM: Final[
    dict[str, Callable[[Tree, Mapping[str, bytes] | None], Mapping[str, bytes]]]
] = {"npm": _npm_loaded}
# Where a version's code loads code it doesn't name (step 4 W4, `LoadedFiles.unnamed`), given
# its tree and what its install hooks and entry points load. An ecosystem without an entry
# here is never taken to.
UNNAMED_BY_ECOSYSTEM: Final[
    dict[str, Callable[[Tree, Mapping[str, bytes]], UnnamedLoad | None]]
] = {"npm": _npm_unnamed}
# What a tree's install runs (npm: `install_sources`), worked out once per version for gate 2
# (`funnel.code_facts`) and `LoadedFiles`. Gate 2 is npm's: a version of an ecosystem without
# an entry here gets no gate-2 code.
INSTALL_BY_ECOSYSTEM: Final[dict[str, Callable[[Tree], Mapping[str, bytes]]]] = {
    "npm": _npm_install
}


class LoadedFiles(Container[str]):
    """The files of a version that may run, in its ecosystem's terms: what its install hooks
    and entry points load (npm: `install_sources` and `load_sources`; `named`), and, when its
    code loads code it doesn't name (`unnamed`; step 4 W4), every file (a computed `require`,
    or a file read handed to `eval`) or every module Node's ESM loader runs (a computed
    `import(...)`: `lang.effects.IMPORTABLE`). Worked out on the first question: only a MEDIUM
    or higher match in a documentation, test or data path asks. An ecosystem with no such
    function loads nothing Stage 2 knows of. `install`: what the tree's install runs, when the
    caller has worked it out already (gate 2 does, for every version)."""

    def __init__(
        self, ecosystem: str, tree: Tree, install: Mapping[str, bytes] | None = None
    ) -> None:
        self.ecosystem = ecosystem
        self.tree = tree
        self.install = install
        self._sources: Mapping[str, bytes] | None = None
        self._unnamed: tuple[UnnamedLoad | None] | None = None

    def _loaded(self) -> Mapping[str, bytes]:
        if self._sources is None:
            loaded = LOADED_BY_ECOSYSTEM.get(self.ecosystem)
            self._sources = loaded(self.tree, self.install) if loaded is not None else {}
        return self._sources

    def named(self, path: object) -> bool:
        """`path` is loaded by name by the install hooks or entry points."""
        return path in self._loaded()

    def unnamed(self, path: str) -> str | None:
        """Where the version's code loads code it doesn't name that may be `path` (`` `path`
        line N: code ``), or None."""
        if self._unnamed is None:
            find = UNNAMED_BY_ECOSYSTEM.get(self.ecosystem)
            self._unnamed = (find(self.tree, self._loaded()) if find is not None else None,)
        found = self._unnamed[0]
        if found is None or not (found.any_file or file_extension(path) in IMPORTABLE):
            return None
        return found.where

    def __contains__(self, path: object) -> bool:
        if self.named(path):
            return True
        return isinstance(path, str) and self.unnamed(path) is not None


def _all_ips_shown(content: bytes, matches: Sequence[FileMatch]) -> bool:
    """`static.hardcoded-ip` reported every IP URL in `content`: past its cap of matches, a
    hook's IP after three metadata URLs would go unseen, so then none is taken for metadata."""
    rule = HardcodedIp()
    text = content.decode("utf-8", errors="replace")
    every = sum(rule.accept(m) for m in rule.pattern.finditer(text))
    return every == sum(m.rule_id == HardcodedIp.id for m in matches)


def _skipped(content: Content) -> bool:
    """Whether the file rules skip `content` when it isn't a source file: when it is binary
    (`util.binary.looks_binary`). Until step 4 W6 a file over `MAX_FILE_BYTES` was skipped
    too; now its first and last `OversizedSource.excerpt_bytes` are read (`analyse`)."""
    return looks_binary(content.first if isinstance(content, Excerpt) else content)


def analyse(
    content: Content, rules: Sequence[FileRule] = RULES, *, source: bool = False
) -> tuple[FileMatch, ...]:
    """The file rules' matches of `content`, read as UTF-8 with its NUL bytes as spaces
    (`util.binary.without_nul`); a rule whose `reads_nul` is true (`static.nul-in-source`,
    and `static.padded-code` since v3: a NUL byte is no whitespace) reads the text with them.
    Nothing for a binary file (`util.binary.looks_binary`) unless `source`: a source or script
    file is always read (step 4 W3; until then one NUL byte in the first 8 KB skipped any
    file).

    A file over `MAX_FILE_BYTES` (step 4 W6; until then skipped) is read in two excerpts, its
    first and its last `OversizedSource.excerpt_bytes`, each matched on its own (a match's
    line in the last one counts the lines before it), and gets `static.oversized-source`
    (when `OversizedSource` is among `rules`). `static.nul-in-source` reads only the first.
    `content` may already be those two (`Excerpt`: a file a partial read did not keep)."""
    if not source and _skipped(content):
        return ()
    if isinstance(content, bytes):
        if len(content) <= MAX_FILE_BYTES:
            return _matches(content, rules)
        content = excerpt_of(content, OversizedSource.excerpt_bytes)
    lines_before = content.lines_before
    head_matches = _matches(content.first, rules)
    tail_matches = tuple(
        m.model_copy(update={"line": m.line + lines_before})
        for m in _matches(content.last, [r for r in rules if not isinstance(r, NulInSource)])
    )
    oversized = tuple(
        rule.match(content.size, MAX_FILE_BYTES)
        for rule in rules
        if isinstance(rule, OversizedSource)
    )
    return head_matches + tail_matches + oversized


def _matches(content: bytes, rules: Sequence[FileRule]) -> tuple[FileMatch, ...]:
    """The file rules' matches of `content` read whole as text (`analyse`). A rule that raises
    on it gives `unanalysed_match` instead (`core.guard`: one file never fails the stage)."""
    raw = content.decode("utf-8", errors="replace")
    text = raw.replace("\x00", " ") if "\x00" in raw else raw
    out: list[FileMatch] = []
    for rule in rules:
        try:
            out.extend(rule.evaluate_text(raw if getattr(rule, "reads_nul", False) else text))
        except PASS_THROUGH:
            raise
        except Exception as exc:  # one file's content must not fail the stage
            out.append(unanalysed_match(f"Stage 2 file rule `{rule.id}`", error_text(exc)))
    return tuple(out)


def unanalysed_match(what: str, why: str) -> FileMatch:
    """`static.unanalysed` for one file's content (`core.guard.unanalysed` as a match)."""
    finding = unanalysed(STATIC_UNANALYSED, what, why)
    return FileMatch(
        rule_id=STATIC_UNANALYSED,
        rule_version=UNANALYSED_VERSION,
        severity=Severity.MEDIUM,
        weight=UNANALYSED_WEIGHT,
        title=UNANALYSED_TITLE,
        explanation=finding.explanation,
        line=1,
        snippet=why,
    )


def analyse_batch(
    batch: PackageBatch,
    trees: Callable[[VersionSnapshot], Tree | Unavailable],
    cache: ContentCache,
    *,
    artifact_rules: Sequence[ArtifactRule] = (),
    threshold: Severity = DEFAULT_THRESHOLD,
    salt: bytes = TEST_SALT,
    progress: Callable[[], None] | None = None,
) -> PackageBatch:
    """Run Stage 2 on a batch. `trees` gives a version's extracted files (fetching as needed).
    Only the files of the base, the version being read, its previous release and the version
    read before it are held at once, however many versions the batch has (decision 0053).
    `progress` is called before each version is read.
    File rules see each new content once; `artifact_rules` see each version's metadata and
    whole file tree. A version whose files are unavailable gets no findings and says why. An
    unavailable base counts as empty: every file of the first version is then new, which costs
    time but can only add findings.

    A new content is new to the batch (not in the base or an earlier version), but whether a
    match is "not new" (`content_matches`) is judged against the version's own previous release
    (`Change.previous`): the version before it in the batch, the base, or a release outside
    the batch (a package publishing two lines, `1.0.x-staging` and `5.0.x-runtime`, in one
    run). Until 2026-11-12 every version was compared with the batch's base, so a later
    version that rebuilt the same obfuscated files (javascript-obfuscator renames on every
    build) or kept any other match of the version before it got the match MEDIUM again, where
    the evaluation (one version against its own previous release) gets it LOW
    (`docs/proposals/precision-round9-S.md`, S2). When the previous release's files are
    unavailable, the base is used, as before, and the reason says so.

    Gate 2 (`funnel.gate2_diff`, decision 0030) then decides each version, over its Stage 1-2
    findings and its files against its `change.previous`'s (the base Stage 3 diffs against,
    not the batch's base): `forwarded` is the gate's, `flagged` says whether Stage 2's own
    findings reached `threshold`. Each tree's `CodeFacts` are worked out once, and only a
    small `CodeDiff` is kept per version until the findings are known. `salt`: the audit
    draw's."""
    # A base read partially is no base for a batch with a version read whole (`partial_base`).
    whole = next(
        (
            c.change.new
            for c in batch.versions
            if batch.base is not None and partial_base(trees, c.change.new, batch.base)
        ),
        None,
    )
    base = (
        (diff_base(trees, whole, batch.base) if whole is not None else trees(batch.base))
        if batch.base
        else None
    )
    base_note = ""
    if isinstance(base, Unavailable):
        base_note = f"; base {_unavailable(base)}"
    missing: dict[str, Unavailable] = {}
    by_artifact: dict[str, tuple[Finding, ...]] = {}
    # The version being read, only: it holds that version's whole tree (decision 0053).
    loaded: list[LoadedFiles] = []
    previous_notes: dict[str, str] = {}
    partial_notes: dict[str, str] = {}
    base_tree = None if isinstance(base, Unavailable) else base
    base_files = BaseFiles(base_tree)
    # The files the version being read is compared with (its own previous release's), and the
    # last version read (with its gate-2 facts): usually the next one's previous release.
    compared = [base_files]
    last: list[tuple[str, Tree, CodeFacts | None]] = []
    # Gate 2: each version's files against its previous release's (`funnel.CodeDiff`).
    diffs: dict[str, CodeDiff] = {}
    base_facts: list[CodeFacts | Unavailable | None] = []

    def batch_base(ecosystem: str) -> CodeFacts | Unavailable | None:
        if not base_facts:
            if base_tree is not None and batch.base is not None:
                base_facts.append(_facts(base_tree, ecosystem, batch.base.manifest)[0])
            else:
                base_facts.append(base if isinstance(base, Unavailable) else None)
        return base_facts[0]

    def own_previous(candidate: Candidate) -> tuple[BaseFiles, CodeFacts | Unavailable | None]:
        """The files Stage 2 compares the version's matches with (the batch's base when its
        previous release's are unavailable), and gate 2's view of the previous release."""
        previous = candidate.change.previous
        ecosystem = candidate.change.new.ref.ecosystem
        if previous is None:
            return base_files, None
        if batch.base is not None and previous.ref.version == batch.base.ref.version:
            return base_files, batch_base(ecosystem)
        if (
            last
            and last[0][0] == previous.ref.version
            and not partial_base(trees, candidate.change.new, previous)
        ):
            return BaseFiles(last[0][1]), last[0][2]
        tree = diff_base(trees, candidate.change.new, previous)
        if isinstance(tree, Unavailable):
            note = f"; previous {previous.ref.version} {_unavailable(tree)}"
            previous_notes[candidate.change.new.ref.version] = note
            return base_files, tree
        return BaseFiles(tree), _facts(tree, ecosystem, previous.manifest)[0]

    def versions() -> Iterator[tuple[str, Tree]]:
        for candidate in batch.versions:
            if progress is not None:
                progress()
            snapshot = candidate.change.new
            version = snapshot.ref.version
            tree = trees(snapshot)
            if isinstance(tree, Unavailable):
                missing[version] = tree
                continue
            by_artifact[version] = tuple(
                f
                for rule in artifact_rules
                for f in guarded(
                    STATIC_UNANALYSED,
                    f"Stage 2 artifact rule `{rule.id}`",
                    partial(rule.evaluate_artifact, snapshot, tree),
                )
            )
            if omitted := omitted_files(tree):
                partial_notes[version] = f"{PARTIAL_NOTE}{partial_summary(omitted)}"
            try:
                facts, install = _facts(tree, snapshot.ref.ecosystem, snapshot.manifest)
                loaded[:] = [LoadedFiles(snapshot.ref.ecosystem, tree, install)]
                compared[0], previous = own_previous(candidate)
                if facts is not None:
                    diffs[version] = code_diff(candidate, facts, previous)
            except PASS_THROUGH:
                raise
            except Exception as exc:  # `core.guard`: gate 2 passes it on its finding
                facts = None
                loaded[:] = [LoadedFiles(snapshot.ref.ecosystem, tree, None)]
                compared[0] = base_files
                failed = unanalysed(STATIC_UNANALYSED, "Gate 2's reading", error_text(exc))
                by_artifact[version] += (failed,)
                diffs[version] = CodeDiff((), None, "files not read", False, 0)
            last[:] = [(version, tree, facts)]
            yield version, tree

    found: dict[str, list[tuple[str, FileMatch]]] = {}
    for item, content in new_contents(base_tree, versions()):
        version = item.first_version
        try:
            matches = content_matches(item, content, compared[0], cache, loaded[0])
        except PASS_THROUGH:
            raise
        except Exception as exc:  # one file's content must not fail the stage
            matches = [unanalysed_match("Stage 2's reading of the file", error_text(exc))]
        for match in matches:
            found.setdefault(version, []).append((item.path, match))
    updated = []
    for candidate in batch.versions:
        version = candidate.change.new.ref.version
        findings = by_artifact.get(version, ()) + tuple(
            match.finding(path) for path, match in found.get(version, [])
        )
        flagged = sorted({f.rule_id for f in findings if at_least(f.severity, threshold)})
        if version in missing:
            reason = f"files {_unavailable(missing[version])}"
        else:
            reason = f"rules: {', '.join(flagged)}" if flagged else "no signal"
        note = partial_notes.get(version, "") + base_note + previous_notes.get(version, "")
        decision = StageDecision(
            stage=STAGE_ID, forwarded=bool(flagged), reason=reason + note, flagged=bool(flagged)
        )
        read = candidate.model_copy(update={"findings": candidate.findings + findings})
        diff: CodeDiff | Unavailable | None = missing.get(version, diffs.get(version))
        if diff is not None:  # None: an ecosystem without gate 2 (`INSTALL_BY_ECOSYSTEM`)
            decision = recorded(decision, gate2_diff(read, diff), read, salt)
        updated.append(read.model_copy(update={"history": (*candidate.history, decision)}))
    return batch.model_copy(update={"versions": tuple(updated)})


def _facts(
    tree: Tree, ecosystem: str, manifest: Mapping[str, Any]
) -> tuple[CodeFacts | None, Mapping[str, bytes] | None]:
    """Gate 2's facts of a tree (`funnel.code_facts`; `manifest`: the release's registry
    metadata) and what its install runs, worked out once; (None, None) for an ecosystem gate 2
    doesn't know."""
    install_of = INSTALL_BY_ECOSYSTEM.get(ecosystem)
    if install_of is None:
        return None, None
    install = install_of(tree)
    return code_facts(tree, manifest, install), install


def _unavailable(missing: Unavailable) -> str:
    return f"{WILL_RETRY if missing.transient else UNAVAILABLE}{missing.reason}"


def has_hook(snapshot: VersionSnapshot) -> bool:
    """Whether the version declares an install hook, in its ecosystem's terms."""
    hooked = INSTALL_HOOK_BY_ECOSYSTEM.get(snapshot.ref.ecosystem)
    return hooked is not None and hooked(snapshot.manifest)


# What a partial read always takes for text, binary or not: `util.binary.text_named`.


def _keep_rank(path: str, head: bytes) -> int:
    """Which text a partial read keeps first when its budget is full (lower first): (0) the
    manifest, `binding.gyp`, and text under a binary format's name (`static.disguised-file`'s
    candidates); (1) the package's own code; (2) code and JSON under `node_modules/`, and its
    own JSON; (3) the rest: documentation, type declarations, source maps, tests, data."""
    name = path.rsplit("/", 1)[-1]
    extension = file_extension(path)
    if path == "package.json" or name == "binding.gyp" or extension in CLAIMS:
        return 0
    if non_executing(path) or TEST_FILES.search(path):
        return 3
    if extension not in SOURCE_EXTENSIONS:
        return 3
    if "node_modules" in path.split("/") or extension in ("json", "json5"):
        return 2
    return 1


# Version 2 (step 4 W3): a file is binary by `util.binary.looks_binary`, not by one NUL byte.
# Version 3 (step 4 W4): code named like documentation (`lib/history.js`) is the package's
# own code (rank 1), not documentation (rank 3; `non_executing`).
# Version 4 (step 4 W6): a text file over `MAX_FILE_BYTES` is kept while it fits the budget
# (`PARTIAL_FILE_BYTES`), no longer omitted as over the per-file limit.
# Version 5 (decision 0048): what is not kept is searched for a native program
# (`rules.embedded`), and a text file over `PARTIAL_FILE_BYTES` keeps its first and last 2 MiB.
# A file under a text's name is text (`util.binary.text_named`), as Stage 2 reads it.
PARTIAL_POLICY: Final = KeepPolicy(
    version=5,
    max_file_bytes=PARTIAL_FILE_BYTES,
    max_kept_bytes=PARTIAL_KEPT_BYTES,
    text=text_named,
    rank=_keep_rank,
    passive=passive_binary,
    excerpt_bytes=OversizedSource.excerpt_bytes,
)


def _npm_hook_paths(manifest: Mapping[str, Any]) -> frozenset[str]:
    from kitsunox.ecosystems.npm.install import hook_paths

    return hook_paths(manifest)


# The package paths a version's install hooks name, from its metadata (before any file is read).
HOOK_PATHS_BY_ECOSYSTEM: Final[dict[str, Callable[[Mapping[str, Any]], frozenset[str]]]] = {
    "npm": _npm_hook_paths
}


def partial_policy(snapshot: VersionSnapshot) -> KeepPolicy:
    """`PARTIAL_POLICY` for this version: the files its install hooks name are kept first
    (rank 0), so a hook's script late in a large package's tar is never left out for the
    budget. A function of the version's metadata, so the policy (and its request key) is the
    same whenever the version is read."""
    hook_paths = HOOK_PATHS_BY_ECOSYSTEM.get(snapshot.ref.ecosystem)
    named = hook_paths(snapshot.manifest) if hook_paths is not None else frozenset()
    if not named:
        return PARTIAL_POLICY

    def rank(path: str, head: bytes) -> int:
        return 0 if path in named else _keep_rank(path, head)

    return replace(PARTIAL_POLICY, rank=rank)


def fetch_limit(
    snapshot: VersionSnapshot,
    max_bytes: int = MAX_ARTIFACT_BYTES,
    hook_max_bytes: int = MAX_HOOK_ARTIFACT_BYTES,
) -> int:
    """The largest declared unpacked size Stage 2 fetches for this version."""
    return max(max_bytes, hook_max_bytes) if has_hook(snapshot) else max_bytes


ReadMode = Literal["whole", "partial"]


def read_mode(
    snapshot: VersionSnapshot,
    max_bytes: int = MAX_ARTIFACT_BYTES,
    hook_max_bytes: int = MAX_HOOK_ARTIFACT_BYTES,
    partial_max_bytes: int = MAX_PARTIAL_ARTIFACT_BYTES,
    hookless_max_bytes: int = HOOKLESS_STREAM_MAX,
) -> ReadMode | None:
    """How Stage 2 reads this version's files, from its metadata alone: whole up to
    `fetch_limit`; partially (decision 0021) when it declares an install hook and at most
    `partial_max_bytes`, or declares none and at most `hookless_max_bytes` (step 4 W6); else
    not at all (None)."""
    size = snapshot.artifact.unpacked_size if snapshot.artifact else None
    if size is None or size <= fetch_limit(snapshot, max_bytes, hook_max_bytes):
        return "whole"
    if size <= (partial_max_bytes if has_hook(snapshot) else hookless_max_bytes):
        return "partial"
    return None


def wide_reason(
    candidate: Candidate,
    first_release: FirstRelease | None,
    known: KnownRoute | None = None,
) -> str | None:
    """Why Stage 2 may read this version's package wide (decision 0043), or None: it declares
    no install hook and more than `HOOKLESS_STREAM_MAX`, at most `WIDE_STREAM_MAX`, and Stage 1
    routed it as new or by a known route (`WIDE_ROUTES`), or its package was first released at
    most `WIDE_YOUNG_DAYS` before it (`first_release`, the run's packuments; not looked up when
    the previous release is already older than that), or a known route's condition holds for it
    (`known`, `KnownRoutes.condition`; asked last). Stage 1 tries the known routes only after
    every other, so the route it recorded for a package OSV has a record for can be `grown`
    (`opencode-skills-collection@5.0.14`, decision 0043 addendum)."""
    change = candidate.change
    size = change.new.artifact.unpacked_size if change.new.artifact else None
    if size is None or not HOOKLESS_STREAM_MAX < size <= WIDE_STREAM_MAX or has_hook(change.new):
        return None
    triage = next((d for d in candidate.history if d.stage == "triage"), None)
    route = route_code(triage.reason) if triage is not None else None
    if change.previous is None or route in WIDE_ROUTES:
        return route or "new"
    age = _wide_young(change, first_release)
    if age is not None:
        return f"first release {age / timedelta(days=1):.1f} days before"
    reason = known(change) if known is not None else None
    return route_code(reason) if reason is not None else None


def _wide_young(change: Change, first_release: FirstRelease | None) -> timedelta | None:
    """How long before this update its package was first released, if at most
    `WIDE_YOUNG_DAYS`."""
    published = change.new.publish.published_at
    before = change.previous.publish.published_at if change.previous else None
    window = timedelta(days=WIDE_YOUNG_DAYS)
    if first_release is None or published is None:
        return None
    if before is not None and published - before > window:
        return None
    first = first_release(change.new.ref.name)
    if first is not None and timedelta(0) <= published - first <= window:
        return published - first
    return None


def wide_packages(
    candidates: Iterable[Candidate],
    first_release: FirstRelease | None,
    known: KnownRoute | None = None,
) -> dict[str, str]:
    """Package name -> why it is read wide (`wide_reason`, its first such version's), sorted.
    The whole package is: its base and every version of its batch are held to the same limit
    (a base read partially is no base for a version read whole, `partial_base`)."""
    found: dict[str, str] = {}
    for candidate in candidates:
        name = candidate.change.new.ref.name
        if (
            name not in found
            and (reason := wide_reason(candidate, first_release, known)) is not None
        ):
            found[name] = reason
    return dict(sorted(found.items()))


def recorded_wide(run_dir: Path) -> frozenset[str]:
    """The packages the run's Stage 1 marked for the wide read (`triage.json`'s `wide_reads`);
    none for a run from before decision 0043 or a file that can't be read."""
    name, key = WIDE_INFO
    try:
        info = json.loads((run_dir / name).read_bytes())
    except OSError, ValueError:
        return frozenset()
    marked = info.get(key) if isinstance(info, dict) else None
    packages = marked.get("packages") if isinstance(marked, dict) else None
    if not isinstance(packages, dict):
        return frozenset()
    return frozenset(name for name in packages if isinstance(name, str))


def partial_base(
    trees: Callable[[VersionSnapshot], Tree | Unavailable],
    version: VersionSnapshot,
    base: VersionSnapshot,
) -> bool:
    """Whether `base` must not serve as `version`'s diff base: `version` is read whole and
    `base` partially (decision 0021, owner option B, 2026-11-14). Such a base counts as
    unavailable, as it was before partial reads existed, so every version that was read whole
    before is decided exactly as before. Only a `trees` that knows read modes
    (`ArtifactFiles.read_mode`) says so."""
    modes = getattr(trees, "read_mode", None)
    return modes is not None and modes(version) == "whole" and modes(base) == "partial"


def diff_base(
    trees: Callable[[VersionSnapshot], Tree | Unavailable],
    version: VersionSnapshot,
    base: VersionSnapshot,
) -> Tree | Unavailable:
    """`trees(base)` as `version`'s diff base (`partial_base`: unavailable, with the reason a
    skipped base always had, when `version` is read whole and `base` partially)."""
    if partial_base(trees, version, base):
        size = base.artifact.unpacked_size if base.artifact else None
        return Unavailable(reason=f"declared unpacked size {size} bytes")
    return trees(base)


class ArtifactFiles:
    """Fetch a version's files through its ecosystem, skipping versions that declare an
    unpacked size over `max_bytes`, or `hook_max_bytes` for a version with an install hook
    (`fetch_limit`): almost all of that volume is platform binaries that the rules skip anyway
    (2026-10-27: versions over 16 MB were 9% of releases and 86% of bytes). A base is held to
    its own limit, so a hook added to a large package can leave its hookless base unread, or
    read partially, which is no base for a version read whole (`partial_base`): all the files
    then count as new (Stage 1 flags an added hook HIGH anyway).

    A version with an install hook over its limit is read partially up to `partial_max_bytes`
    (`read_mode`, decision 0021), and one without a hook up to `hookless_max_bytes` (step 4
    W6), or `wide_max_bytes` for a package in `wide` (step 4 M1, decision 0043:
    `recorded_wide`), when the ecosystem can (`PartialArtifacts`): streamed once, its text and
    code kept under `PARTIAL_POLICY`, its binaries listed in the tree's `omitted`. Base,
    previous release or the version itself: the same rule for each."""

    def __init__(
        self,
        ecosystem: Ecosystem,
        max_bytes: int = MAX_ARTIFACT_BYTES,
        hook_max_bytes: int = MAX_HOOK_ARTIFACT_BYTES,
        partial_max_bytes: int = MAX_PARTIAL_ARTIFACT_BYTES,
        hookless_max_bytes: int = HOOKLESS_STREAM_MAX,
        *,
        wide: Collection[str] = frozenset(),
        wide_max_bytes: int = WIDE_STREAM_MAX,
    ) -> None:
        self.ecosystem = ecosystem
        self.max_bytes = max_bytes
        self.hook_max_bytes = hook_max_bytes
        self.partial_max_bytes = partial_max_bytes
        self.hookless_max_bytes = hookless_max_bytes
        self.wide = frozenset(wide)
        self.wide_max_bytes = wide_max_bytes

    def read_mode(self, snapshot: VersionSnapshot) -> ReadMode | None:
        """`read_mode` under this reader's limits; "partial" only when the ecosystem can."""
        hookless = self.hookless_max_bytes
        if snapshot.ref.name in self.wide:
            hookless = max(hookless, self.wide_max_bytes)
        mode = read_mode(
            snapshot,
            self.max_bytes,
            self.hook_max_bytes,
            self.partial_max_bytes,
            hookless,
        )
        if mode == "partial" and not isinstance(self.ecosystem, PartialArtifacts):
            return None
        return mode

    def __call__(self, snapshot: VersionSnapshot) -> Tree | Unavailable:
        artifact = snapshot.artifact
        if artifact is None:
            return Unavailable(reason="no artifact")
        mode = self.read_mode(snapshot)
        ecosystem = self.ecosystem
        if mode is None:
            return Unavailable(reason=f"declared unpacked size {artifact.unpacked_size} bytes")
        try:
            if mode == "partial" and isinstance(ecosystem, PartialArtifacts):
                return ecosystem.fetch_artifact_partial(artifact, partial_policy(snapshot))
            return ecosystem.fetch_artifact(artifact)
        except (FetchError, ValueError) as exc:  # ValueError: integrity or archive errors
            return Unavailable(
                reason=f"{type(exc).__name__}: {exc}"[:300],
                transient=isinstance(exc, TransientFetchError),
            )


def static_run(
    run_dir: Path,
    files: Callable[[VersionSnapshot], Tree | Unavailable],
    cache: ContentCache,
    *,
    workers: int = 8,
    artifact_rules: Sequence[ArtifactRule] = (),
    finish: Callable[[], None] | None = None,
    salt: bytes = TEST_SALT,
    progress: Callable[[], None] | None = None,
) -> tuple[PackageBatch, ...]:
    """Stage 2 over a triaged run: reads `batches.jsonl`, writes `static.jsonl` (the same
    batches in the same order, each version with Stage 2 findings and decision). `files` must
    be thread-safe. `finish` runs once every version is analysed, before `static.jsonl` is
    written (atomically, `write_jsonl`): the caller saves its request snapshot there, so a
    run that has `static.jsonl` has the snapshot too. `salt`: gate 2's audit draw's.
    `progress` is called (from any thread) before each version is read."""
    lines = (run_dir / "batches.jsonl").read_bytes().splitlines()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        batches = tuple(
            pool.map(
                lambda line: analyse_batch(
                    PackageBatch.load_json(line),
                    files,
                    cache,
                    artifact_rules=artifact_rules,
                    salt=salt,
                    progress=progress,
                ),
                [line for line in lines if line.strip()],
            )
        )
    if finish is not None:
        finish()
    write_jsonl(run_dir / "static.jsonl", batches)
    return batches


def record_static(
    data: DataDir,
    run_id: str,
    factory: EcosystemFactory,
    *,
    workers: int = 8,
    client: httpx.Client | None = None,
    seed: Snapshot | None = None,
    progress: Callable[[], None] | None = None,
    rule_processes: int = 1,
) -> tuple[PackageBatch, ...]:
    """Stage 2 on a recorded, triaged run, fetching live. Tarballs go into the data directory's
    blob store (immutable, so a tarball already fetched is not fetched again), and the requests
    are recorded in `static-snapshot.json` next to the run (before `static.jsonl` is
    written). A `seed` (the run's own earlier
    snapshot, when re-scoring) serves what it holds as recorded and keeps it. `progress` is
    called (from any thread) for each version and each piece of a download. `rule_processes`
    above 1: new files' rules run in that many worker processes (`stages.rule_workers`,
    decision 0055), with the same result. The caller holds `DataDir.lock()`."""
    from kitsunox.stages.rule_workers import RuleWorkers  # here: it imports this module

    run_dir = data.run_dir(run_id)
    snapshot = seed if seed is not None else Snapshot()
    fetcher = HttpFetcher(
        store=data.blobs,
        snapshot=snapshot,
        mode=FetchMode.RECORD,
        immutable_index=data.immutable_index,
        client=client,
        progress=progress,
    )
    workers_apart = RuleWorkers(rule_processes, RULES) if rule_processes > 1 else None
    cache = ContentCache(
        data.cache_db(STAGE_ID), RULES, apart=workers_apart.analyse if workers_apart else None
    )
    try:
        ecosystem = factory(fetcher)
        files = ArtifactFiles(ecosystem, wide=recorded_wide(run_dir))
        batches = static_run(
            run_dir,
            files,
            cache,
            workers=workers,
            artifact_rules=ARTIFACT_RULES_BY_ECOSYSTEM.get(ecosystem.name, ()),
            finish=lambda: snapshot.save(run_dir / STATIC_SNAPSHOT),
            salt=data.audit_salt(),
            progress=progress,
        )
    finally:
        if workers_apart is not None:
            workers_apart.close()
        cache.close()
        fetcher.close()
    return batches


def needs_retry(batches: Iterable[PackageBatch]) -> bool:
    """Whether any version or base of a Stage 2 result failed on the network."""
    return any(
        c.history[-1].stage == STAGE_ID and WILL_RETRY in c.history[-1].reason
        for b in batches
        for c in b.versions
    )
