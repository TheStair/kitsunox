"""The funnel: the gates between the stages, as pure functions (step 3).

Each stage after Stage 1 should read only what the one before it could not rule out. A gate
looks at a version once its stage has run and either passes it to the next stage, or drops it
with a reason; a version whose files could not be read exits (an operational loss, not a gate).
The live stages and the evaluation's predictors call only the functions here, so the two make
the same decision; nothing here reads the disk, the network or the clock. In this step the
gates are defined first and wired into the stages afterwards (shadow mode, then enforce).

- **One bar:** `signal(findings)`, any finding at MEDIUM or above (`WEAK_ALONE` included), or a
  score (`core.scoring.score`) of at least `GATE_SCORE`. Every gate passes a version with it.
- **Gate 1** (Stage 1, after the intel rules): the bar, then Stage 1's own routes (decision
  0008; since step 4 W22 also `young`, an update of a package first released at most 7 days
  before it; since step 4 M1 the known routes, `labelled`, `labelled-name`, `labelled-account`
  and `reported`, decision 0042), then an incomplete intel lookup, then a batch sibling (set
  when the batches are formed). Anything else drops: `no-signal`, stratum `low` (a LOW finding) or
  `clean`.
- **Gate 2** (Stage 2): the bar, then install code (any, changed or not: owner option B; a
  hook that is only a shell command counts, `install_code`),
  no usable base, a changed entry point in the manifest, or a changed runnable file. A release
  whose runnable files, manifest entry points and install code all equal its previous
  release's cannot get a Stage 3 finding that release didn't also get, so it drops
  (`no-code-change`). A version without files and below the bar exits (`no-files`).
- **Gate 3** (Stage 3): the bar over Stages 1-3's raw findings (Stage 4's `explained()` is not
  applied, so the gate stays conservative), or a name Stage 4 must look up
  (`npm.undeclared-package`). Anything else drops: `no-finding` or `below-gate`.
- **Stage 4 entry:** `gates` (passed gate 3), `git-dependency`, `follow-on` (set by the
  follow-on pass) or `audit` (a drop an audit draw carried on).

A decision is recorded as a code, `<gate>:<pass|drop|exit>:<code>[:<stratum>]`
(`GateDecision.encode`, `GateDecision.parse`): only this module writes and reads it.

Audits: in enforce mode a dropped version is still carried on when its keyed hash
`audit_draw(salt, ref)` falls below the stratum's rate (`audit_rate`), so every gate's losses
can be estimated. Shadow mode (`FunnelMode`) computes and records every gate but drops
nothing.

The install-code parts are npm's (`install_sources`, `install_commands`, `gyp_commands`): npm
is the only ecosystem the tarball stages read.

**One definition of "install code unchanged"** (step 4 W10): `install_fingerprint`, a hash of
what installing a release runs (its install files' contents, the tarball's hook commands, the
gyp commands and the registry's hook commands; since v2 the package.json fields and data files
it names, since v3 also what the install rules read without its naming it). Gate 2
(`code_diff`) and Stage 3 (`CodeChange.install_unchanged`) both compare a release's
fingerprint with its previous release's; the install rules read Stage 3's. Gate 2 finds the
install files by their names (`install_sources`); Stage 3 also follows files that run as code
under another name (step 4 W8, `code_files`), so on a release whose install code loads such a
file the two can differ, and Stage 3's is the one that sees the file.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal, Protocol, cast, get_args

from kitsunox.core.models import (
    Candidate,
    Entered,
    Finding,
    PackageVersionRef,
    Severity,
    StageDecision,
    Via,
)
from kitsunox.core.rules import NOT_EVALUATED
from kitsunox.core.scoring import at_least, score
from kitsunox.ecosystems.npm.gitdep import read_manifest
from kitsunox.ecosystems.npm.install import (
    BIN_PACKAGES,
    declared,
    gyp_commands,
    install_commands,
    install_sources,
)
from kitsunox.ecosystems.npm.rules.metadata import INSTALL_HOOKS, scripts
from kitsunox.lang.javascript import language_for
from kitsunox.rules.partial import omitted_files
from kitsunox.util.binary import read_as_binary
from kitsunox.util.hashing import sha256_hex
from kitsunox.util.volatile import MAX_MASKED_BYTES, masked

# The one bar every gate uses (`signal`): a score of 4 is a weak MEDIUM plus a LOW, or LOWs
# that a single MEDIUM would equal. Measured on the 13 live runs of 2026-12-17, no report is
# lost at any bar from 3 to 6 (step-3 brief, gate 3 simulation).
GATE_SCORE: Final = 4.0
SIGNAL_SEVERITY: Final = Severity.MEDIUM
# Stage 3's finding that names a package Stage 4 must look up (`npm.undeclared.missing`).
LOOKUP_RULES: Final = frozenset({"npm.undeclared-package"})

Gate = Literal["g1", "g2", "g3", "g4"]
Verb = Literal["pass", "drop", "exit"]
FunnelMode = Literal["shadow", "enforce"]

# Stage 1's routes (decision 0008), by the reason `stages/triage.py` records, as gate-1 codes.
ROUTES: Final[Mapping[str, str]] = {
    "watched package": "watched",
    "new package": "new",
    "install hook": "hook",
    "unpacked size unknown": "size-unknown",
    "small update": "small",
}
GROWN_REASON: Final = "unpacked size grew"
# Step 4 W22 (owner question 5, default on): an update of a package whose first release is at
# most `triage.YOUNG_DAYS` days older than it (`triage.young_age`); its reason starts with this.
YOUNG_REASON: Final = "young package"
# Step 4 M1 (decision 0042): an update of a package OSV, our reports or its account already
# speak against (`stages/known.KnownRoutes`), by the start of the reason, as gate-1 codes, in
# the order Stage 1 tries them.
KNOWN_ROUTES: Final[Mapping[str, str]] = {
    "labelled package": "labelled",
    "near a labelled name": "labelled-name",
    "labelled account": "labelled-account",
    "reported package": "reported",
}

# Every code, by gate and verb, with the strata it may carry (None: no stratum). The order of
# a gate's pass codes is the order it tries them in.
CODES: Final[Mapping[tuple[Gate, Verb], Mapping[str, tuple[str | None, ...]]]] = {
    ("g1", "pass"): {
        "signal": (None,),
        "watched": (None,),
        "new": (None,),
        "hook": (None,),
        "grown": (None,),
        "size-unknown": (None,),
        "small": (None,),
        "young": (None,),
        "labelled": (None,),
        "labelled-name": (None,),
        "labelled-account": (None,),
        "reported": (None,),
        "intel-incomplete": (None,),
        "batch-sibling": (None,),
    },
    ("g1", "drop"): {"no-signal": ("low", "clean")},
    ("g2", "pass"): {
        "signal": (None,),
        # `unchanged`: the install code equals the previous release's (owner option A, only
        # measured in step 3).
        "install-code": (None, "unchanged"),
        "no-base": (None,),
        "manifest-entry": (None,),
        "code-changed": (None,),
    },
    ("g2", "drop"): {"no-code-change": ("low", "clean")},
    # Only `transient` is retried next tick (`static.WILL_RETRY`).
    ("g2", "exit"): {"no-files": ("size-cap", "fetch-failed", "transient", "no-artifact")},
    ("g3", "pass"): {"signal": (None,), "lookup": (None,)},
    ("g3", "drop"): {"no-finding": (None,), "below-gate": ("low",)},
    ("g4", "pass"): {entered: (None,) for entered in get_args(Entered)},
}

# The audit rate (pi) enforce mode would use for a drop, by gate and stratum (a drop without a
# stratum: its code). About 1,400 audits a day, ~1% of versions (step-3 brief, W5).
AUDIT_RATES: Final[Mapping[tuple[Gate, str], float]] = {
    ("g1", "low"): 0.05,
    ("g1", "clean"): 0.005,
    ("g2", "low"): 0.05,
    ("g2", "clean"): 0.01,
    ("g3", "low"): 0.05,
    ("g3", "no-finding"): 0.01,
}

# The gate definitions' version, in the `gates` fingerprint (`gates_fingerprint`): 1 is step 3's
# shadow funnel (W5); 2 (step 4 W10): gate 2's `install-code:unchanged` is `install_fingerprint`'s,
# so a release read partially whose install code was read whole can carry it; 3 (step 4 W22):
# gate 1's `young` route; 4 (step 4 review fixes): `install_fingerprint` v2 also covers the
# package.json fields and data files install code names, so fewer releases are `unchanged`;
# 5 (ultrareview of #7, 2026-12-23): `install_fingerprint` v3 also covers what the install
# rules read besides (`_READ_FIELDS`, `_declared_run`, a program named in another case); 6
# (ultrareview of #7, re-review): `install_fingerprint` v4; 7 (fix loop F1, 2026-12-24):
# `install_fingerprint` v5, and gate 2 passes a version whose files it couldn't read on its
# `static.unanalysed` finding (`core.guard`); 8 (fix loop F7, 2026-12-24): `install_fingerprint`
# v6; 9 (fix loop F8, 2026-12-24): `install_fingerprint` v7; 10 (review round 1 of the fix
# loop, 2026-12-24): `install_fingerprint` v8; 11 (review round 2 of the fix loop,
# 2026-12-24): `install_fingerprint` v9; 12 (review round 3 of the fix loop, 2026-12-24):
# `install_fingerprint` v10; 13 (step 4 M1, decision 0042): gate 1's `labelled`,
# `labelled-name`, `labelled-account` and `reported` routes, and (decision 0043) gate 2's
# `no-files:size-cap` exit only above 137 MiB for the packages Stage 1 marks for the wide read;
# 14 (decision 0043 addendum): that mark also when a known route's condition holds and another
# route was recorded.
GATES_VERSION: Final = 14
# Audited versions (`entered` = `audit`) enforce mode compares with their repository, at most
# this many a run, after every funnel version (step-3 brief, W5 and W9).
MAX_AUDIT_COMPARISONS: Final = 10
# The salt of tests and of a caller without a data directory: a live data directory has its
# own secret one (`DataDir.audit_salt`), so a publisher can't tell which versions are audited.
TEST_SALT: Final = b"kitsunox test audit salt, not a secret"

# What loading a package runs and what installing it runs, as its manifest declares them.
ENTRY_FIELDS: Final = ("main", "module", "exports", "imports", "bin", "browser", "type", "gypfile")
GYP_SUFFIXES: Final = (".gyp", ".gypi")

Tree = Mapping[str, bytes]


class Missing(Protocol):
    """A version whose files could not be read (`stages.static.Unavailable`)."""

    @property
    def reason(self) -> str: ...

    @property
    def transient(self) -> bool: ...


@dataclass(frozen=True, slots=True)
class GateDecision:
    """One gate's decision about one version. `stratum` splits a code for the audit sample
    (`low` / `clean`) or says more about a pass (`install-code:unchanged`); `detail` is for
    people (rules, changed paths) and is not part of the code."""

    gate: Gate
    passed: bool
    code: str
    stratum: str | None = None
    detail: str = ""

    def __post_init__(self) -> None:
        strata = CODES.get((self.gate, self.verb), {}).get(self.code)
        if strata is None:
            raise ValueError(f"no {self.verb} code {self.code!r} at {self.gate}")
        if self.stratum not in strata:
            raise ValueError(f"no stratum {self.stratum!r} for {self.gate}:{self.code}")

    @property
    def verb(self) -> Verb:
        if self.passed:
            return "pass"
        return "exit" if self.code in CODES.get((self.gate, "exit"), {}) else "drop"

    @property
    def audit_stratum(self) -> str | None:
        """The `AUDIT_RATES` key of a drop (its stratum, else its code); None otherwise."""
        if self.verb != "drop":
            return None
        return self.stratum or self.code

    def encode(self) -> str:
        parts = [self.gate, self.verb, self.code]
        if self.stratum is not None:
            parts.append(self.stratum)
        return ":".join(parts)

    @classmethod
    def parse(cls, text: str) -> GateDecision:
        """The decision `encode` wrote (without its `detail`); ValueError for anything else."""
        parts = text.split(":")
        if len(parts) not in (3, 4):
            raise ValueError(f"not a funnel code: {text!r}")
        gate, verb, code = parts[:3]
        stratum = parts[3] if len(parts) == 4 else None
        if gate not in get_args(Gate) or verb not in get_args(Verb):
            raise ValueError(f"not a funnel code: {text!r}")
        decision = cls(gate=cast(Gate, gate), passed=verb == "pass", code=code, stratum=stratum)
        if decision.verb != verb:
            raise ValueError(f"not a funnel code: {text!r}")
        return decision


def signal(findings: Iterable[Finding]) -> bool:
    """The bar of every gate: a finding at MEDIUM or above (`WEAK_ALONE` too), or a score
    of at least `GATE_SCORE`."""
    found = tuple(findings)
    return any(at_least(f.severity, SIGNAL_SEVERITY) for f in found) or score(found) >= GATE_SCORE


def _signal_detail(findings: Iterable[Finding]) -> str:
    found = tuple(findings)
    medium = sorted({f.rule_id for f in found if at_least(f.severity, SIGNAL_SEVERITY)})
    return ", ".join(medium) if medium else f"score {score(found):g}"


def _stratum(findings: Iterable[Finding]) -> str:
    return "low" if any(f.severity is Severity.LOW for f in findings) else "clean"


def route_code(reason: str) -> str | None:
    """The gate-1 code of Stage 1's route reason (`triage.code_route`, the watched route);
    None for a reason that is not a route (`rules: ...`, `no signal`)."""
    if reason.startswith(GROWN_REASON):
        return "grown"
    if reason.startswith(YOUNG_REASON):
        return "young"
    for start, code in KNOWN_ROUTES.items():
        if reason.startswith(f"{start}: "):
            return code
    return ROUTES.get(reason)


def intel_incomplete(findings: Iterable[Finding]) -> bool:
    """Whether a Stage 1 rule could not check part of the version (a `NOT_EVALUATED` finding:
    a lookup that failed after its retries, or one over the lookup caps). It is never read as
    "checked and clean" (decision 0009), so gate 1 passes it."""
    return any(
        f.severity is Severity.INFO and f.explanation.startswith(NOT_EVALUATED) for f in findings
    )


def gate1(candidate: Candidate) -> GateDecision:
    """Gate 1, on a version Stage 1 (with its intel rules) has decided: the bar over its
    findings, then the route Stage 1 recorded, then an incomplete lookup. A batch sibling is
    passed when the batches are formed (`batch_sibling`)."""
    triage = next((d for d in candidate.history if d.stage == "triage"), None)
    if triage is None:
        raise ValueError(f"{candidate.change.new.ref} has no Stage 1 decision")
    findings = candidate.findings
    if signal(findings):
        return GateDecision("g1", True, "signal", detail=_signal_detail(findings))
    if triage.forwarded and (route := route_code(triage.reason)) is not None:
        return GateDecision("g1", True, route, detail=triage.reason)
    if intel_incomplete(findings):
        return GateDecision("g1", True, "intel-incomplete")
    return GateDecision("g1", False, "no-signal", _stratum(findings), f"score {score(findings):g}")


def batch_sibling() -> GateDecision:
    """Gate 1 for a version read only because another version of its package passed."""
    return GateDecision("g1", True, "batch-sibling")


def runnable_index(tree: Tree, install: Mapping[str, bytes] | None = None) -> dict[str, str]:
    """Path -> SHA-256 of every file that can run: JavaScript and TypeScript sources
    (`language_for`), gyp files, and what installing runs (`install_sources`, also the code a
    hook passes inline and the shell scripts install code starts). `install`:
    `install_sources(tree)`, when the caller has it already."""
    sources = install_sources(tree) if install is None else install
    index = {
        path: sha256_hex(content)
        for path, content in tree.items()
        if language_for(path) is not None or path.lower().endswith(GYP_SUFFIXES)
    }
    index.update((path, sha256_hex(content)) for path, content in sources.items())
    return dict(sorted(index.items()))


def entry_manifest(manifest: Mapping[str, Any]) -> dict[str, Any]:
    """What a manifest says loading and installing the package runs: its entry fields
    (`ENTRY_FIELDS`) and its install hook commands, as `scripts.<hook>`."""
    entries = {field: manifest[field] for field in ENTRY_FIELDS if field in manifest}
    hooks = scripts(manifest)
    entries.update((f"scripts.{hook}", hooks[hook]) for hook in INSTALL_HOOKS if hook in hooks)
    return entries


def _tarball_entries(tree: Tree) -> dict[str, Any]:
    return entry_manifest(read_manifest(tree.get("package.json")) or {})


def _exit_stratum(missing: Missing) -> str:
    if missing.transient:
        return "transient"
    if missing.reason == "no artifact":
        return "no-artifact"
    if missing.reason.startswith("declared unpacked size"):
        return "size-cap"
    return "fetch-failed"


# What installing a tree runs, as path -> code (npm: `install_sources`, or Stage 3's
# `InstallEntries` with the files it runs as code under another name).
InstallSources = Callable[[Tree], Mapping[str, bytes]]
# Hashed into every `install_fingerprint`. 2 (step 4 review fixes): the package.json fields
# and the shipped data files the install code reads (`install_inputs`). 3 (ultrareview of #7,
# 2026-12-23): what the install rules read besides that: the fields they read whether the code
# names them or not (`_READ_FIELDS`), which of the packages install code runs are declared
# dependencies (`_declared_run`), and a shipped program named in another case. 4 (re-review,
# 2026-12-23): the scripts a shell script starts (`npm.install.script_started`) are read with
# only the lines that start outside a quoted string as comments and messages
# (`lang.shell.mask_script_messages`), so a script named on a line of a string spanning lines
# is no longer missed. 5 (fix loop F1, 2026-12-24): `util.volatile` masking is linear (a
# prerelease or build is masked up to 256 characters, a content hash at most 64), and a named
# data file over `MAX_MASKED_BYTES` (1 MiB) is hashed unmasked. 6 (fix loop F7, 2026-12-24):
# Stage 3's install files take in more of the files run as code under another name
# (`code_files`: a binary-looking head, `path.join(__dirname, ...)`, `createRequire`, `node <
# x`, `cat x | node`, `sh -c 'node x'`, `.JSON`). 7 (fix loop F8, 2026-12-24, U9-6): a string or
# command names data files by its paths whole and their base names (`_path_names`), no longer
# by every word: `node dist/postinstall.js` or `node-gyp-build` named the directories `dist` and
# `build`, so every shipped data file below them was an install input rebuilt each release. 8
# (review round 1 of the fix loop, 2026-12-24): an install file that lists a directory
# (`readdirSync`, `opendir`, `glob`) names the data files beside it (`_LISTS`), and string
# literals joined with `+` name the path they spell (`"pay" + "load.dat"`): a payload swapped
# into a data file such code reads by a name built at run time read as unchanged. 9 (review
# round 2 of the fix loop, 2026-12-24): what counts is a file read or loaded by a path built at
# run time beside the install file (`_built_reads`: `path.join(__dirname, \`pay${x}.dat\`)`,
# `[...].join("")`, `"pay".concat(...)`, `"pay" + e + ...`), or a listing of the install file's
# own directory in a file that reads such a path; a listing alone (`readdirSync(bin)` then
# `chmod`, a bundle's helper, `require("glob")`) no longer counts every data file beside it.
# 10 (review round 3 of the fix loop, 2026-12-24): a built read's path held in a name the file
# declares is read through it, the fixed head after its place names the directory whose data
# files count (`path.join(__dirname, "templates", n)`: `templates/`), a template's
# `${__dirname}` is fixed, a file read with no place in its path counts the install file's
# directory when the file names its place anywhere, a relative one the package root's; reads
# and listings are read one after another, comments left out (`_built_reads`).
FINGERPRINT_VERSION: Final = 10
# package.json fields left out of the fingerprint although install code may read them: ones
# nearly every release changes and that can't name a download source (the version a download
# URL is built from is the release's own; dependencies are registry packages, other rules'),
# and `scripts` (the hooks are `install_commands`).
_VOLATILE_FIELDS: Final = frozenset(
    {
        "name",
        "version",
        "description",
        "keywords",
        "readme",
        "readmeFilename",
        "gitHead",
        "scripts",
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "peerDependenciesMeta",
        "optionalDependencies",
        "bundleDependencies",
        "bundledDependencies",
    }
)
# Fields an install tool reads without the install code naming them: `prebuild-install` builds
# its download URL from `repository` (or `binary.host`) and reads `config`; `node-pre-gyp` from
# `binary`.
_TOOL_FIELDS: Final = (
    ("prebuild-install", ("repository", "binary", "config")),
    ("node-pre-gyp", ("binary",)),
)
# Fields read whether or not the install code names them (v3): `npm.install-download` takes
# cargo-dist's `artifactDownloadUrls` as a download whenever the install code reaches the
# network (`artifactDownloadUrl`: its older, singular form), and `gypfile: false` stops npm's
# own `node-gyp rebuild` of a `binding.gyp`.
_READ_FIELDS: Final = frozenset({"artifactDownloadUrl", "artifactDownloadUrls", "gypfile"})
# A package name in a command or a string (`@scope/name`, `name`), as `npx` or `npm install`
# would be given it (v3).
_PACKAGE_NAME: Final = re.compile(r"@[\w.-]+/[\w.-]+|[\w.-]+")
# A program's suffixes: Windows finds `codex.exe` as `CODEX.EXE` (v3).
_PROGRAM_SUFFIXES: Final = (".exe", ".msi")
# Shipped files that are never install input: documentation, source maps, type declarations.
_NOT_INPUT: Final = re.compile(
    r"(?:^|/)(?:readme|license|licence|changelog|history|authors|notice)[^/]*$"
    r"|\.(?:md|markdown|map|d\.ts|d\.mts|d\.cts)$",
    re.IGNORECASE,
)
_WORDS: Final = (re.compile(r"[\w$]+"), re.compile(r"[\w$-]+"), re.compile(r"[\w$.-]+"))
# A path as a string or a command gives it (v7): no quotes, spaces, `=`, `:`, `*`, braces.
_PATH_TOKEN: Final = re.compile(r"[\w$.@+~/-]+")
# A string literal in install code (a path is one; an identifier that happens to match a
# directory's name is not). Possessive and line-bounded: an unclosed quote costs its line.
_STRING: Final = re.compile(r""""[^"\n]*+"|'[^'\n]*+'|`[^`]*+`""")
# Literals joined with `+` (v8): `"pay" + "load.dat"` names `payload.dat`.
_JOINED: Final = re.compile(
    r"""(?:"[^"\n]*+"|'[^'\n]*+')(?:\s*+\+\s*+(?:"[^"\n]*+"|'[^'\n]*+')){1,32}+"""
)
_PIECE: Final = re.compile(r""""([^"\n]*+)"|'([^'\n]*+)'""")
# A read or a load of a file by its path (v9, `_built_reads`), and a listing of a directory: the
# first argument is read up to its end.
_READS: Final = re.compile(
    r"(?<![\w$])(?:(?P<load>require|import)|readFile(?:Sync)?|createReadStream"
    r"|read[Jj](?:son|SON)(?:Sync)?|copyFile(?:Sync)?|cpSync)\s*\("
)
_LISTS: Final = re.compile(
    r"(?<![\w$])(?:readdir|opendir|glob|globSync|readdirSync|opendirSync)\s*\("
)
# What a fixed path is made of: literals without substitutions, the file's own place, and the
# calls that join them (`path.join(__dirname, "a.dat")`).
_FIXED_PIECE: Final = re.compile(
    r""""[^"\n]*+"|'[^'\n]*+'|`[^`$]*+`|\b(?:__dirname|__filename|import\s*\.\s*meta\s*\.\s*"""
    r"""(?:url|dirname|filename)|process\s*\.\s*cwd|(?:path\s*\.\s*)?(?:join|resolve|dirname)"""
    r"""|fileURLToPath|new\s+URL)\b|[\s(),+]"""
)
# The file's own place (`__dirname`, `import.meta`) or npm's working directory, the package's
# root (`process.cwd()`), as a path starts from it (v10).
_PLACE: Final = re.compile(
    r"\b(?:(?P<own>__dirname|__filename|import\s*\.\s*meta(?:\s*\.\s*(?:url|dirname|filename))?)"
    r"|(?P<root>process\s*\.\s*cwd\s*\(\s*\)))"
)
# A substitution of the file's own place in a template is a fixed piece (v10, review round 3:
# `${__dirname}/index.js` is no path built at run time).
_PLACE_SUBSTITUTION: Final = re.compile(
    r"\$\{\s*(?:__dirname|__filename|import\s*\.\s*meta\s*\.\s*(?:url|dirname|filename)"
    r"|process\s*\.\s*cwd\s*\(\s*\))\s*\}"
)
_OWN_DIRECTORY: Final = re.compile(
    r"""\s*(?:__dirname|["'`]\.?/?["'`]|process\s*\.\s*cwd\s*\(\s*\))\s*[,)]"""
)
# A path's fixed head, after its place (`_head`): literals, `,` (a join's `/`) and `+`.
_HEAD_TOKEN: Final = re.compile(
    r""""([^"\n]*+)"|'([^'\n]*+)'|`([^`$]*+)(\$\{|`)|(,)|([+\s]+)|(\))"""
)
_NAME: Final = re.compile(r"[A-Za-z_$][\w$]*")
MAX_ARGUMENT_CHARS: Final = 400
MAX_NAME_HOPS: Final = 2  # names a read's path is followed through to its value (`_value_of`)


def _first_argument(text: str, at: int) -> tuple[str, int]:
    """The text of a call's first argument, from just after its `(` (at most
    `MAX_ARGUMENT_CHARS` outside comments), and where it ends: up to the comma or
    parenthesis that ends it, outside strings. Comments are left out (v10: a 400-character
    comment hid the path after it)."""
    depth, index, quote, kept = 0, at, "", 0
    out: list[str] = []
    while index < len(text) and kept < MAX_ARGUMENT_CHARS:
        char = text[index]
        if not quote and text.startswith("/*", index):
            close = text.find("*/", index + 2)
            index = len(text) if close < 0 else close + 2
            continue
        if not quote and text.startswith("//", index):
            close = text.find("\n", index)
            index = len(text) if close < 0 else close
            continue
        if quote:
            if char == "\\":
                out.append(text[index : index + 2])
                index, kept = index + 2, kept + 2
                continue
            if char == quote:
                quote = ""
        elif char in "\"'`":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif char == "," and depth == 0:
            break
        out.append(char)
        index, kept = index + 1, kept + 1
    return "".join(out), index


def _value_of(code: str, argument: str) -> str:
    """A read's path, with a name the file declares followed to its value (v10: `const file =
    path.join(__dirname, n); readFileSync(file)`), `MAX_NAME_HOPS` deep."""
    for _ in range(MAX_NAME_HOPS):
        name = argument.strip()
        if not _NAME.fullmatch(name):
            break
        found = re.search(
            r"(?<![\w$.])(?:const|let|var)\s+" + re.escape(name) + r"\s*=(?![=>])", code
        )
        if found is None:
            break
        argument, _ = _first_argument(code, found.end())
    return argument


def _head(argument: str, at: int) -> str:
    """The directory a path's fixed head names after its place at `at` (`_PLACE`'s end):
    `path.join(__dirname, "templates", n)` gives `templates`, `` `${__dirname}/../x/${n}` ``
    `../x`, `__dirname + "/" + n` or `path.join(__dirname, n)` nothing."""
    head = ""
    if argument[at:].startswith("}"):
        at += 1  # a template's `${__dirname}`
    while (token := _HEAD_TOKEN.match(argument, at)) is not None:
        double, single, template, opened, comma, _, closing = token.groups()
        if closing is not None:
            break
        if comma is not None:
            head += "/"
        elif template is not None:
            head += template
            if opened == "${":
                break
        elif double is not None or single is not None:
            head += double if double is not None else (single or "")
        at = token.end()
    return head.rsplit("/", 1)[0].strip("/") if "/" in head else ""


def _built_reads(code: str) -> set[tuple[str, str]]:
    """The directories install code reads or loads files in by a path built at run time
    (v9), as (`own` for the install file's directory or `root` for the package's, a path
    from there): a read's first argument holds anything but literals and the calls that join
    them. v9 counted only a path whose own text names its place (`__dirname`, `import.meta`).
    v10 (review round 3 of the fix loop): a path held in a name the file declares is read
    through it (`_value_of`); its fixed head after its place names the directory
    (`path.join(__dirname, "templates", n)`: `templates`, not every file beside it); a
    template's `${__dirname}` is fixed; a file read with no place in its path is in the
    install file's directory when the file names its place anywhere (`const here =
    __dirname`), and a relative one in the package's root, where npm runs install scripts
    (`` readFileSync(`dist/${n}.dat`) ``). A listing of its own directory (`readdirSync(
    __dirname)`, `"."`) or of one a name holds in a file that reads any built path counts its
    own directory. Matches are read one after another (a match inside another's argument,
    `require(require(...`, is skipped: about 50 steps per byte before)."""
    out: set[tuple[str, str]] = set()
    named = _PLACE.search(code) is not None
    built = False
    at = 0
    while (call := _READS.search(code, at)) is not None:
        raw, at = _first_argument(code, call.end())
        argument = _PLACE_SUBSTITUTION.sub("", raw)
        if not _FIXED_PIECE.sub("", argument):
            continue
        value = _value_of(code, argument)
        place = _PLACE.search(value)
        if place is not None:
            built = True
            fixed = _PLACE_SUBSTITUTION.sub("", value)
            if not _FIXED_PIECE.sub("", fixed):
                continue  # a name holding a fixed path
            out.add(("root" if place.group("root") else "own", _head(value, place.end())))
            continue
        built = True
        loads = call.group("load") is not None
        literal = re.match(r"""\s*[`"']([^`"'$\n]*)""", value)
        if literal is not None and not literal.group(1).startswith("/"):
            head = literal.group(1)
            where = head.rsplit("/", 1)[0] if "/" in head else ""
            out.add(("own" if loads else "root", where))
        elif named and not loads:
            out.add(("own", ""))
    if not built:
        return out
    at = 0
    while (listing := _LISTS.search(code, at)) is not None:
        argument, at = _first_argument(code, listing.end())
        if _OWN_DIRECTORY.match(code, listing.end()) or _FIXED_PIECE.sub("", argument).strip():
            out.add(("own", ""))
            break
    return out


def _directory(install: str, base: str, relative: str) -> str | None:
    """The package path of a directory `_built_reads` gives for the install file `install`,
    or None outside the package."""
    start = (install.rsplit("/", 1)[0] if "/" in install else "") if base == "own" else ""
    parts: list[str] = [p for p in start.split("/") if p]
    for part in relative.replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(part)
    return "/".join(parts)


def install_inputs(
    tree: Tree, found: Mapping[str, bytes], text: Iterable[str]
) -> tuple[dict[str, str], dict[str, str]]:
    """What install code reads besides its own code (fingerprint v2): the package.json fields
    (from the tarball's `package.json`) that the install code (`found`) or the hook and gyp
    commands (`text`) name as a word, or that a tool they run reads (`_TOOL_FIELDS`), other
    than `_VOLATILE_FIELDS`, as field -> JSON; and the shipped data files (not code, not
    documentation, `_NOT_INPUT`) that a string literal of the install code or a command names
    (`_STRING`; an identifier is no path) by a path, its base name or a directory named whole
    (since v7 not a directory a longer path passes through: `_path_names`), as
    path -> SHA-256 (`_data_hash`; an omitted file's recorded SHA-256). Both are compared with
    the strings that change with every release masked (`util.volatile`). A cargo-dist
    installer's `artifactDownloadUrls`, a `binary.host`, a
    `templates/settings.json` the postinstall copies into the user's home. Since v3 also the
    fields `npm.install-download` reads whether or not the code names them (`_READ_FIELDS`),
    and a program's file whose name a command gives in another case (`CODEX.EXE` for
    `codex.exe`). Since v8-v9 also every data file beside an install file that reads a file
    there by a path built at run time (`_built_reads`). Known limit: a name built at run time
    that does not start from the install file's own place (`__dirname`) is not seen."""
    fields, data, _ = _inputs(tree, found, text)
    return fields, data


def _inputs(
    tree: Tree, found: Mapping[str, bytes], text: Iterable[str]
) -> tuple[dict[str, str], dict[str, str], set[str]]:
    """`install_inputs`' fields and data files, and the package names (`_PACKAGE_NAME`, lower
    case) that a string of the install code or a command holds, for `_declared_run`."""
    words: set[str] = set()
    names: set[str] = set()
    packages: set[str] = set()
    code = [content.decode("latin-1") for content in found.values()]
    commands = list(text)
    for chunk in code + commands:
        for pattern in _WORDS:
            words.update(pattern.findall(chunk))
    for chunk in [m.group(0) for c in code for m in _STRING.finditer(c)] + commands:
        names.update(_path_names(chunk))
        packages.update(name.lower() for name in _PACKAGE_NAME.findall(chunk))
    for chunk in code:
        for pieces in _JOINED.finditer(chunk):
            spelled = "".join(a or b for a, b in _PIECE.findall(pieces.group(0)))
            names.update(_path_names(spelled))
    listing = {
        directory
        for path, chunk in zip(found, code, strict=True)
        for base, relative in _built_reads(chunk)
        if (directory := _directory(path, base, relative)) is not None
    }
    programs = {n.lower() for n in names if n.lower().endswith(_PROGRAM_SUFFIXES)}
    texts = code + commands
    manifest = read_manifest(tree.get("package.json")) or {}
    joined = "\n".join(texts)
    tools = {f for tool, fields in _TOOL_FIELDS if tool in joined for f in fields}
    fields = {
        key: masked(json.dumps(value, sort_keys=True, ensure_ascii=True, default=str))
        for key, value in manifest.items()
        if key not in _VOLATILE_FIELDS
        and not key.startswith("_")
        and (key in words or key in tools or key in _READ_FIELDS)
    }
    data = {
        path: _data_hash(path, content)
        for path, content in tree.items()
        if _named_data(path, found, names, programs, listing)
    }
    data.update(
        (o.path, o.sha256)
        for o in omitted_files(tree)
        if _named_data(o.path, found, names, programs, listing)
    )
    return dict(sorted(fields.items())), dict(sorted(data.items())), packages


def _path_names(chunk: str) -> set[str]:
    """The names a string or a command gives files by (v7): each path in it (`_PATH_TOKEN`,
    `\\` read as `/`, without `.`/`..` parts and empty ones) whole and its base name.
    `dist/postinstall.js` names `dist/postinstall.js` and `postinstall.js`, not the directory
    `dist` (U9-6: v2-v6 took every word, so a path's directories named every data file below
    them); a directory named alone (`"templates"`, `"./assets/"`, `"lib/tpl"`) still names
    the files below it."""
    out: set[str] = set()
    for token in _PATH_TOKEN.findall(chunk.replace("\\", "/")):
        parts = [p for p in token.split("/") if p not in ("", ".", "..")]
        if parts:
            out.add("/".join(parts))
            out.add(parts[-1])
    return out


def _declared_run(manifest: Mapping[str, Any], packages: set[str]) -> list[str]:
    """Which of the packages the install code or a command names (`packages`, also through a
    bin name: `tsc` is `typescript`) are dependencies the registry's metadata declares
    (`install.declared`), sorted (v3). `npm.install-download` reads `npx <name>` and `npm
    install <name>` as a download only when `<name>` is not declared: a release that drops
    the dependency its unchanged hook runs makes npx fetch it. The other dependencies and
    every version range are left out."""
    named = packages | {BIN_PACKAGES[p] for p in packages if p in BIN_PACKAGES}
    return sorted(declared(manifest) & named)


def _data_hash(path: str, content: bytes) -> str:
    """A named data file's SHA-256: of its bytes when it is read as binary, otherwise of its
    text with the strings that change with every release masked (`util.volatile`: versions,
    dates and build stamps, digests, integrity values), as `npm.install-script-changed`
    compares install code. A `checksums.json` or `VERSION` file that only follows the
    release's version is the same input. A file over `MAX_MASKED_BYTES` (fingerprint v5) is
    hashed as it is, unmasked: masking up to 16 MB for every version in two stages cost more
    than it saves, and a big data file read as changed only keeps the install code "changed"
    (ultrareview of #7, finding 7)."""
    if read_as_binary(path, content) or len(content) > MAX_MASKED_BYTES:
        return sha256_hex(content)
    return sha256_hex(masked(content.decode("utf-8", "replace")).encode())


def _named_data(
    path: str,
    found: Mapping[str, bytes],
    names: set[str],
    programs: set[str],
    listing: set[str],
) -> bool:
    """Whether a shipped file is a data file a string or command names (`_path_names`): one
    of its directories or its base name, or (v7) consecutive parts of its path
    (`assets/tpl/a.txt` for `assets/tpl`), or (v3) a program's name in any case (`programs`,
    the `.exe`/`.msi` names, lower case), as `npm.install-download`'s `[exe]` finds it
    (`exe_runs`), or (v8) a file in the directory of an install file that reads a path built
    at run time there (`listing`; v9, `_built_reads`)."""
    if path == "package.json" or path in found or language_for(path) is not None:
        return False
    if path.lower().endswith(GYP_SUFFIXES) or _NOT_INPUT.search(path):
        return False
    if (path.rsplit("/", 1)[0] if "/" in path else "") in listing:
        return True
    parts = path.split("/")
    if any(part in names or part.lower() in programs for part in parts):
        return True
    lengths = {n.count("/") + 1 for n in names if "/" in n}
    return any(
        "/".join(parts[i : i + length]) in names
        for length in lengths
        if length <= len(parts)
        for i in range(len(parts) - length + 1)
    )


def install_fingerprint(
    tree: Tree,
    manifest: Mapping[str, Any],
    install_entries: InstallSources,
    sources: Mapping[str, bytes] | None = None,
) -> str | None:
    """The SHA-256 of what installing the release runs (step 4 W10): the SHA-256 of each
    file `install_entries` gives for `tree` (its install sources, inline hook code included),
    the hook commands of the tarball's `package.json` (`install_commands`), the commands
    `binding.gyp` runs (`gyp_commands`), and the install hooks of `manifest`, the registry's
    metadata for the release (`_registry_hooks`), and (v2) what the install code reads besides
    its code: the package.json fields and shipped data files it names (`install_inputs`;
    since v3 the registry's hook commands name them too), and (v3) which of the packages it
    runs are declared dependencies (`_declared_run`). Two releases whose fingerprints are
    equal install the same code with the same inputs it names, and the install rules
    (`npm.install-download`, `npm.install-persistence`) read the same things in both;
    "install code unchanged" means that. Version 1 left the inputs out, so a release that only
    moved `artifactDownloadUrls` or `binary.host` to another host, or changed a template the
    postinstall copies, read as unchanged and the W11/W12 rules skipped it. Version 2 still
    left out what the rules read without the code naming it: `artifactDownloadUrls` read
    through a computed key, a dependency dropped so that the hook's `npx` downloads it, a
    `CODEX.EXE` shipped for a hook's `codex.exe`, `gypfile`.

    `sources`: `install_entries(tree)`, when the caller has it. None: the install code can't be
    known whole. That is a partial read (decision 0021) whose install code may sit in a file it
    didn't keep: one of the omitted files is a gyp file, or the install sources differ when the
    omitted files are put back as empty files (an omitted file is named by a hook, or loaded or
    started by install code). A partial read whose install code was all kept has a
    fingerprint; an omitted data file the install code names counts by the SHA-256 the read
    recorded for it."""
    found = install_entries(tree) if sources is None else sources
    if omitted := omitted_files(tree):
        paths = [o.path for o in omitted]
        if any(p.lower().endswith(GYP_SUFFIXES) for p in paths):
            return None
        restored = dict(tree) | {p: b"" for p in paths if p not in tree}
        if install_entries(restored).keys() != found.keys():
            return None
    commands = install_commands(tree)
    gyp = tuple(gyp_commands(tree))
    registry = _registry_hooks(manifest)
    fields, data, packages = _inputs(tree, found, [*commands.values(), *gyp, *registry.values()])
    return _fingerprint(
        {path: sha256_hex(content) for path, content in found.items()},
        commands,
        gyp,
        registry,
        fields,
        data,
        _declared_run(manifest, packages),
    )


def _fingerprint(
    files: Mapping[str, str],
    commands: Mapping[str, str],
    gyp: tuple[str, ...],
    registry: Mapping[str, str],
    fields: Mapping[str, str],
    data: Mapping[str, str],
    dependencies: Sequence[str],
) -> str:
    parts = {
        "version": FINGERPRINT_VERSION,
        "files": dict(sorted(files.items())),
        "commands": dict(sorted(commands.items())),
        "gyp": list(gyp),
        "registry": dict(sorted(registry.items())),
        "fields": dict(sorted(fields.items())),
        "data": dict(sorted(data.items())),
        "dependencies": list(dependencies),
    }
    return sha256_hex(json.dumps(parts, sort_keys=True, ensure_ascii=True).encode())


def unchanged(new: str | None, old: str | None) -> bool | None:
    """Whether two releases' install fingerprints say their install code is the same; None
    when either is unknown (no base, or install code not read whole)."""
    if new is None or old is None:
        return None
    return new == old


@dataclass(frozen=True, slots=True)
class CodeFacts:
    """What gate 2 needs of one release's files, worked out once per tree (`code_facts`): its
    runnable files (`runnable_index`), the code its install runs (`install_sources`, hashed),
    its hook commands and gyp commands, the entry points its own `package.json` names, whether
    it was read partially (decision 0021), and its `install_fingerprint`."""

    runnable: Mapping[str, str]
    install: Mapping[str, str]
    commands: Mapping[str, str]
    gyp: tuple[str, ...]
    entries: Mapping[str, Any]
    partial: bool
    fingerprint: str | None


def code_facts(
    tree: Tree, manifest: Mapping[str, Any], install: Mapping[str, bytes] | None = None
) -> CodeFacts:
    """`tree`'s `CodeFacts`, with `manifest` the release's registry metadata (its hooks are part
    of the fingerprint). `install`: `install_sources(tree)`, when the caller has it."""
    sources = install_sources(tree) if install is None else install
    return CodeFacts(
        runnable=runnable_index(tree, sources),
        install={path: sha256_hex(content) for path, content in sorted(sources.items())},
        commands=install_commands(tree),
        gyp=tuple(gyp_commands(tree)),
        entries=_tarball_entries(tree),
        partial=bool(omitted_files(tree)),
        fingerprint=install_fingerprint(tree, manifest, install_sources, sources),
    )


@dataclass(frozen=True, slots=True)
class CodeDiff:
    """Gate 2's view of a release's files against its previous release's (`code_diff`), small
    enough to keep for every version of a batch until its findings are known: its install
    code (`install_code`), whether it equals the previous release's (`install_fingerprint`;
    None: no previous release, its files weren't read, or either install code wasn't read
    whole), why there is no usable base (None: there is one), whether a manifest entry point
    changed and how many runnable files did."""

    install: tuple[str, ...]
    install_unchanged: bool | None
    no_base: str | None
    manifest_entry: bool
    changed: int


def _registry_hooks(manifest: Mapping[str, Any]) -> dict[str, str]:
    hooks = scripts(manifest)
    return {hook: hooks[hook] for hook in INSTALL_HOOKS if hooks.get(hook, "").strip()}


def install_code(facts: CodeFacts, manifest: Mapping[str, Any]) -> tuple[str, ...]:
    """Everything installing the release runs, by name: the files its install runs
    (`install_sources`), its hook commands in the tarball's `package.json`
    (`package.json:scripts.<hook>`) and in the registry's metadata
    (`registry:scripts.<hook>`), and `binding.gyp` when it makes the install run commands.
    Empty: installing it runs nothing. A hook that is only a shell command (`curl ... | sh`,
    `npx ...`, `echo ... >> ~/.bashrc`) names no file, yet Stage 3's install rules read its
    command line: `npm.install-download` (since v7, step 4 W11) and `npm.install-persistence`
    (since v8, W12) when the install code is new or changed (`install_fingerprint`), and
    `npm.install-script-loader` changed or not."""
    names = dict.fromkeys(facts.install)
    names.update(
        (f"package.json:scripts.{hook}", None)
        for hook, command in sorted(facts.commands.items())
        if command.strip()
    )
    names.update((f"registry:scripts.{hook}", None) for hook in _registry_hooks(manifest))
    if facts.gyp:
        names["binding.gyp"] = None
    return tuple(names)


def code_diff(candidate: Candidate, facts: CodeFacts, base: CodeFacts | Missing | None) -> CodeDiff:
    """`facts` (the version's files) against `base` (its `change.previous`'s files, the base
    Stage 3 diffs against; None: none was read)."""
    change = candidate.change
    previous = change.previous
    usable = base if isinstance(base, CodeFacts) else None
    no_base: str | None = None
    if previous is None:
        no_base = "new package"
    elif facts.partial:
        no_base = "read partially"
    elif base is None:
        no_base = "previous release not read"
    elif usable is None:
        no_base = f"previous release unavailable: {cast(Missing, base).reason}"
    elif usable.partial:
        no_base = "previous release read partially"
    install = install_code(facts, change.new.manifest)
    # Install code is compared whenever both fingerprints are known, a partial read's too.
    same = unchanged(facts.fingerprint, usable.fingerprint) if usable and previous else None
    if no_base is not None or usable is None or previous is None:
        return CodeDiff(install, same, no_base or "no base", False, 0)
    entry = (
        entry_manifest(change.new.manifest) != entry_manifest(previous.manifest)
        or facts.entries != usable.entries
    )
    new, old = facts.runnable, usable.runnable
    changed = sum(new.get(p) != old.get(p) for p in new.keys() | old.keys())
    return CodeDiff(install, same, None, entry, changed)


def gate2(
    candidate: Candidate,
    tree: Tree | Missing,
    base_tree: Tree | Missing | None,
) -> GateDecision:
    """Gate 2, on a version Stage 2 has read (`candidate` with Stages 1-2's findings), with its
    files and those of the release it is diffed against in Stage 3 (`change.previous`; not
    Stage 2's batch base). `base_tree` None: no previous release, or none was read."""
    if not isinstance(tree, Mapping):
        return gate2_diff(candidate, tree)
    previous = candidate.change.previous
    base = (
        code_facts(base_tree, previous.manifest if previous else {})
        if isinstance(base_tree, Mapping)
        else base_tree
    )
    facts = code_facts(tree, candidate.change.new.manifest)
    return gate2_diff(candidate, code_diff(candidate, facts, base))


def gate2_diff(candidate: Candidate, diff: CodeDiff | Missing) -> GateDecision:
    """Gate 2 from the version's `CodeDiff` (or why its files are missing): the bar over
    Stages 1-2's findings, then a missing version exits, then install code (changed or not:
    owner option B; stratum `unchanged` when its `install_fingerprint` equals the previous
    release's), no usable base, a changed manifest entry point, a changed runnable
    file; anything else drops."""
    findings = candidate.findings
    if signal(findings):
        return GateDecision("g2", True, "signal", detail=_signal_detail(findings))
    if not isinstance(diff, CodeDiff):
        return GateDecision("g2", False, "no-files", _exit_stratum(diff), diff.reason)
    if diff.install:
        stratum = "unchanged" if diff.install_unchanged else None
        return GateDecision("g2", True, "install-code", stratum, ", ".join(diff.install))
    if diff.no_base is not None:
        return GateDecision("g2", True, "no-base", detail=diff.no_base)
    if diff.manifest_entry:
        return GateDecision("g2", True, "manifest-entry")
    if diff.changed:
        return GateDecision("g2", True, "code-changed", detail=f"{diff.changed} files")
    return GateDecision(
        "g2", False, "no-code-change", _stratum(findings), f"score {score(findings):g}"
    )


def gate3(candidate: Candidate) -> GateDecision:
    """Gate 3, on a version Stage 3 has decided (`candidate` with Stages 1-3's findings)."""
    findings = candidate.findings
    if signal(findings):
        return GateDecision("g3", True, "signal", detail=_signal_detail(findings))
    if lookups := sorted({f.rule_id for f in findings if f.rule_id in LOOKUP_RULES}):
        return GateDecision("g3", True, "lookup", detail=", ".join(lookups))
    total = score(findings)
    if total <= 0:
        return GateDecision("g3", False, "no-finding", detail="score 0")
    return GateDecision("g3", False, "below-gate", "low", f"score {total:g}")


def stage4_entry(candidate: Candidate, *, git_dependency: bool = False) -> Entered | None:
    """How enforce mode lets the version into Stage 4, from the gate codes on its history:
    `gates` when it passed gate 3 with no drop before; else `git-dependency` when Stage 4
    reads a git dependency of it (`git_dependency`: `gitdeps.wanted`); else `audit` when every
    drop on the way was carried on by an audit draw (`StageDecision.audit`); else None. A
    history with no codes was written before the funnel, when every version entered Stage 4:
    `gates`. The follow-on pass sets `follow-on` itself."""
    coded = [
        (decision, GateDecision.parse(decision.code))
        for decision in candidate.history
        if decision.code is not None
    ]
    if not coded:
        return "gates"
    reached: Entered | None = None
    audited = False
    for decision, gate in coded:
        if gate.gate == "g4":
            continue
        if gate.passed:
            if gate.gate == "g3":
                reached = "audit" if audited else "gates"
                break
            continue
        if gate.verb == "drop" and decision.audit is not None:
            audited = True
            continue
        audited = False  # dropped, or exited without files: enforce stops here
        break
    else:
        reached = "audit" if audited else None
    if reached == "gates":
        return "gates"
    if git_dependency:
        return "git-dependency"
    return reached


def audit_draw(salt: bytes, ref: PackageVersionRef) -> float:
    """The version's audit draw in [0, 1): `HMAC-SHA256(salt, "npm:name@version")` read as a
    big-endian integer, over 2**256. Keyed, so it is the same on every run and unknown to a
    publisher without the salt."""
    digest = hmac.new(salt, str(ref).encode(), hashlib.sha256).digest()
    return int.from_bytes(digest, "big") / 2**256


def audit_rate(gate: Gate, stratum: str | None) -> float:
    """The rate (pi) enforce mode audits a drop at (`AUDIT_RATES`; `GateDecision.audit_stratum`
    gives the stratum); 0 for anything else."""
    if stratum is None:
        return 0.0
    return AUDIT_RATES.get((gate, stratum), 0.0)


def audited(gate: GateDecision, salt: bytes, ref: PackageVersionRef) -> float | None:
    """The rate (pi) enforce mode audits this drop at, when the version's draw falls below it,
    so enforce would carry the drop on; None for a pass, an exit, or a drop not drawn."""
    if gate.verb != "drop":
        return None
    rate = audit_rate(gate.gate, gate.audit_stratum)
    return rate if rate > 0 and audit_draw(salt, ref) < rate else None


def recorded(
    decision: StageDecision, gate: GateDecision, candidate: Candidate, salt: bytes
) -> StageDecision:
    """`decision` (the stage's own) with its gate's outcome: `forwarded` = the gate passed, the
    gate's `code`, the `score` of the findings so far (the pre-Stage-4 score) and, for a drop
    an audit draw would carry on in enforce mode, its rate (`audit`). Shadow mode drops
    nothing whatever this says."""
    return decision.model_copy(
        update={
            "forwarded": gate.passed,
            "code": gate.encode(),
            "score": score(candidate.findings),
            "audit": audited(gate, salt, candidate.change.new.ref),
        }
    )


def stage4_exit(candidate: Candidate) -> GateDecision | None:
    """Where enforce mode stops a version that doesn't enter Stage 4: its first drop no audit
    draw carries on, or its exit without files. None when nothing stops it (or its history has
    no codes). Every version therefore has exactly one of `stage4_entry` and this, except one
    whose gates all passed before gate 3 had run (none, in a finished run)."""
    for decision in candidate.history:
        if decision.code is None:
            continue
        gate = GateDecision.parse(decision.code)
        if gate.gate == "g4" or gate.passed:
            continue
        if gate.verb == "drop" and decision.audit is not None:
            continue
        return gate
    return None


def report_via(entered: Entered | None, *, follow_on_audit: bool = False) -> Via:
    """How enforce mode would reach a report Stage 4 made: `funnel` for a version that entered
    through the gates or a git dependency, `follow-on` for one only the follow-on pass let in,
    `audit` for any other (a dropped version: enforce reports it only when an audit draw
    carries it on, else not at all). `follow_on_audit`: the report rests on the follow-on of a
    release reported only `via` an audit, so the chain is the audit's too."""
    if follow_on_audit:
        return "audit"
    if entered in ("gates", "git-dependency"):
        return "funnel"
    if entered == "follow-on":
        return "follow-on"
    return "audit"


# How a report counts in M1 and M2 (`report_count`, decisions 0030 and 0036).
ReportCount = Literal["reported", "shadow-loss", "audit-draw"]


def report_count(via: Via | None, entered: Entered | None, mode: object) -> ReportCount:
    """How a report counts as a release (M1) and in a review item (M2), from its `via`, its
    `entered` and its run's funnel `mode` (`funnel_mode`):

    - `audit-draw`: enforce mode reaches it only because the version's audit draw came up:
      counted apart, in neither M1 nor M2 (decision 0036). In enforce mode every `via` audit
      is one (a dropped version no draw carried on is never correlated there); in shadow mode
      only a version that `entered` by an audit draw;
    - `shadow-loss`: shadow mode reported it and enforce mode would not: `via` audit on any
      other entry (the gates drop it and no draw carries it on, or the report rests on a
      repository comparison enforce wouldn't make). The report is real, so it counts in M1
      and M2 like any other, and is listed as a loss of the gates: the losses shadow mode
      exists to show (Ultrareview of #7). A follow-on chained on a `via` audit release
      counts here too, whether that release was a draw or a loss (the chain doesn't say), and
      so does every `via` audit of a report written before `ReportEntry.entered`;
    - `reported`: any other (`via` funnel or follow-on, or none: before the funnel).

    A `mode` other than `enforce` (None: not recorded) reads as shadow, the deployment's
    default: a report it can't place is counted rather than set apart."""
    if via != "audit":
        return "reported"
    if mode == "enforce" or entered == "audit":
        return "audit-draw"
    return "shadow-loss"


def funnel_mode(info: Mapping[str, object]) -> str | None:
    """The funnel mode a run's `correlate.json` (`info`) records (`funnel.mode`), or None."""
    block = info.get("funnel")
    mode = block.get("mode") if isinstance(block, Mapping) else None
    return mode if isinstance(mode, str) else None


def gates_fingerprint(salt: bytes, mode: FunnelMode) -> dict[str, object]:
    """What decided a run's gates, for `correlate.json`: the bar, the definitions' version,
    the audit rates, the salt's SHA-256 (never the salt) and the mode."""
    return {
        "version": GATES_VERSION,
        "gate_score": GATE_SCORE,
        "audit_rates": {f"{gate}:{stratum}": rate for (gate, stratum), rate in AUDIT_RATES.items()},
        "salt_sha256": sha256_hex(salt),
        "mode": mode,
    }
