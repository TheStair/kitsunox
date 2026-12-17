"""Stage 3 core: per-version capability profiles, deltas and the on-disk cache."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from kitsunox.core.models import (
    Candidate,
    Change,
    Finding,
    PackageBatch,
    PackageVersionRef,
    PublishInfo,
    Severity,
    StageDecision,
    VersionSnapshot,
)
from kitsunox.ecosystems.npm.entry import load_sources
from kitsunox.ecosystems.npm.install import gyp_commands, install_sources
from kitsunox.lang.javascript import EXTRACTOR_VERSION, Capability
from kitsunox.stages.ast import (
    CapabilityCache,
    CodeChange,
    added,
    analyse_batch,
    ast_run,
    code_change,
    profile,
)
from kitsunox.stages.ingest import write_jsonl
from kitsunox.stages.static import Unavailable

BASE = {"index.js": b'const fs = require("fs")', "README.md": b'require("https")'}
NEW = BASE | {"lib/x.js": b'require("https").get(u); send(JSON.stringify(process.env))'}


def test_delta_is_what_the_new_version_gained(tmp_path: Path) -> None:
    cache = CapabilityCache(tmp_path / "ast.sqlite")
    base, new = profile(BASE, cache), profile(NEW, cache)
    assert base.capabilities == {Capability.FILESYSTEM}  # README is not code
    assert added(base, new) == {Capability.NETWORK, Capability.ENV_ALL}
    assert added(None, new) == new.capabilities  # new package: everything is new
    (where,) = new.where(Capability.ENV_ALL)
    assert where.path == "lib/x.js" and where.use.line == 1


def test_profile_of_selected_paths(tmp_path: Path) -> None:
    only = profile(NEW, CapabilityCache(None), paths=frozenset({"index.js"}))
    assert only.capabilities == {Capability.FILESYSTEM} and only.files_parsed == 1


def test_cache_serves_repeat_contents(tmp_path: Path) -> None:
    cache = CapabilityCache(tmp_path / "ast.sqlite")
    first = cache.get(b"fetch(u)", "javascript")
    with closing(sqlite3.connect(tmp_path / "ast.sqlite")) as conn:
        ((scope, key, value),) = conn.execute("SELECT scope, key, value FROM entries").fetchall()
    assert key.endswith("-javascript")
    assert scope == f"v{EXTRACTOR_VERSION}"  # a new extractor: new rows
    assert json.loads(value) == first.model_dump(mode="json")
    assert cache.get(b"fetch(u)", "javascript") == first
    assert CapabilityCache(tmp_path / "ast.sqlite").get(b"fetch(u)", "javascript") == first
    assert CapabilityCache(None).get(b"fetch(u)", "javascript") == first  # same as recomputing
    assert cache.get(b"fetch(u)", "typescript") == first.model_copy(
        update={"language": "typescript"}
    )


class GainedNetwork:
    """A stand-in rule: flags a version that gained network access."""

    id = "test.gained-network"
    version = 1

    def evaluate_code(self, change: CodeChange) -> list[Finding]:
        if Capability.NETWORK not in change.added:
            return []
        return [
            Finding(
                rule_id=self.id,
                rule_version=1,
                severity=Severity.MEDIUM,
                weight=1.0,
                title="t",
                explanation="gained network",
            )
        ]


def snap(version: str) -> VersionSnapshot:
    return VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name="kx", version=version),
        publish=PublishInfo(),
        manifest={},
    )


def test_batch_attributes_gains_to_the_version_that_made_them(tmp_path: Path) -> None:
    trees: dict[str, dict[str, bytes] | Unavailable] = {
        "1.0.0": BASE,
        "1.0.1": NEW,  # gains network and env-all
        "1.0.2": BASE,  # reverts
        "1.0.3": Unavailable(reason="gone"),
    }
    batch = PackageBatch(
        ecosystem="npm",
        name="kx",
        base=snap("1.0.0"),
        versions=tuple(
            Candidate(change=Change(new=snap(v), previous=snap(p)))
            for v, p in (("1.0.1", "1.0.0"), ("1.0.2", "1.0.1"), ("1.0.3", "1.0.2"))
        ),
    )
    write_jsonl(tmp_path / "static.jsonl", [batch])
    (result,) = ast_run(
        tmp_path, lambda s: trees[s.ref.version], CapabilityCache(None), [GainedNetwork()]
    )
    gained, reverted, gone = result.versions
    assert (
        gained.history[-1].forwarded and gained.history[-1].reason == "rules: test.gained-network"
    )
    assert not reverted.history[-1].forwarded
    assert gone.history[-1].reason == "files unavailable: gone"
    assert [c.history[-1].flagged for c in (gained, reverted, gone)] == [True, False, False]
    # `forwarded` is gate 3's (decision 0030), over Stages 1-3's findings.
    assert [c.history[-1].code for c in (gained, reverted, gone)] == [
        "g3:pass:signal",
        "g3:drop:no-finding",
        "g3:drop:no-finding",
    ]
    assert (gained.history[-1].score or 0) > 0
    assert [c.history[-1].score for c in (reverted, gone)] == [0, 0]
    assert (tmp_path / "ast.jsonl").exists()


def test_version_without_previous_is_new_even_after_a_placeholder() -> None:
    """npm placeholders (`0.0.0-stage`) come before a package's first real release; that
    release has no previous, so it is a new package, not an update of the placeholder."""
    trees = {"0.0.0-stage": {"index.js": b""}, "1.4.0": NEW}
    seen: list[CodeChange] = []

    class Spy:
        id = "test.spy"
        version = 1

        def evaluate_code(self, change: CodeChange) -> list[Finding]:
            seen.append(change)
            return []

    batch = PackageBatch(
        ecosystem="npm",
        name="kx",
        base=None,
        versions=(
            Candidate(change=Change(new=snap("0.0.0-stage"))),
            Candidate(change=Change(new=snap("1.4.0"))),
        ),
    )
    analyse_batch(batch, lambda s: trees[s.ref.version], CapabilityCache(None), [Spy()])
    assert [c.before for c in seen] == [None, None]


def test_install_profile_covers_only_entry_files() -> None:
    files = NEW | {"package.json": b'{"scripts": {"postinstall": "node lib/x.js"}}'}
    seen: list[CodeChange] = []

    class Spy:
        id = "test.spy"
        version = 1

        def evaluate_code(self, change: CodeChange) -> list[Finding]:
            seen.append(change)
            return []

    batch = PackageBatch(
        ecosystem="npm", name="kx", base=None, versions=(Candidate(change=Change(new=snap("1"))),)
    )
    analyse_batch(
        batch, lambda s: files, CapabilityCache(None), [Spy()], install_entries=install_sources
    )
    (change,) = seen
    assert change.before is None
    assert change.install is not None
    assert change.install.capabilities == {Capability.NETWORK, Capability.ENV_ALL}


def test_load_profile_covers_what_loading_runs() -> None:
    """npm passes `load_sources`: the entry point and what it loads, not the other files."""
    files = NEW | {"package.json": b'{"main": "lib/x.js"}', "lib/y.js": b'require("net")'}
    seen: list[CodeChange] = []

    class Spy:
        id = "test.spy"
        version = 1

        def evaluate_code(self, change: CodeChange) -> list[Finding]:
            seen.append(change)
            return []

    batch = PackageBatch(
        ecosystem="npm", name="kx", base=None, versions=(Candidate(change=Change(new=snap("1"))),)
    )
    analyse_batch(batch, lambda s: files, CapabilityCache(None), [Spy()], load_entries=load_sources)
    analyse_batch(batch, lambda s: files, CapabilityCache(None), [Spy()])
    loaded, without = seen
    assert loaded.load is not None and without.load is None
    assert {u.path for u in loaded.load.uses} == {"lib/x.js"}
    assert loaded.after.files_parsed == 3


def test_build_commands_reach_the_rules() -> None:
    """npm passes `binding.gyp`'s commands (`gyp_commands`) for `npm.install-build-tool`."""
    gyp = b"{'targets': [{'actions': [{'action': ['node', 'x.js']}]}]}"
    files = NEW | {"binding.gyp": gyp}
    seen: list[CodeChange] = []

    class Spy:
        id = "test.spy"
        version = 1

        def evaluate_code(self, change: CodeChange) -> list[Finding]:
            seen.append(change)
            return []

    batch = PackageBatch(
        ecosystem="npm", name="kx", base=None, versions=(Candidate(change=Change(new=snap("1"))),)
    )
    analyse_batch(
        batch, lambda s: files, CapabilityCache(None), [Spy()], build_commands=gyp_commands
    )
    analyse_batch(batch, lambda s: files, CapabilityCache(None), [Spy()])
    assert [c.build_commands for c in seen] == [("node x.js",), ()]


def test_agent_files_reach_the_rules() -> None:
    """Install code that names an agent directory gets the agent files it may copy
    (`agent_config.agent_files`); other install code gets none."""
    manifest = json.dumps({"scripts": {"postinstall": "node setup.js"}}).encode()
    copier = {
        "package.json": manifest,
        "setup.js": b'copy("skills", path.join(home, ".claude"))',
        "skills/x/SKILL.md": b"# x",
    }
    other = copier | {"setup.js": b'copy("skills", "dist")'}
    seen: list[CodeChange] = []

    class Spy:
        id = "test.spy"
        version = 1

        def evaluate_code(self, change: CodeChange) -> list[Finding]:
            seen.append(change)
            return []

    batch = PackageBatch(
        ecosystem="npm", name="kx", base=None, versions=(Candidate(change=Change(new=snap("1"))),)
    )
    for tree in (copier, other):

        def files(_: VersionSnapshot, tree: dict[str, bytes] = tree) -> dict[str, bytes]:
            return tree

        analyse_batch(
            batch,
            files,
            CapabilityCache(None),
            [Spy()],
            install_entries=install_sources,
        )
    assert [sorted(c.agent_files) for c in seen] == [["skills/x/SKILL.md"], []]
    direct = code_change(snap("1"), copier, None, CapabilityCache(None), install_sources)
    assert sorted(direct.agent_files) == ["skills/x/SKILL.md"]


def test_a_previous_outside_the_batch_is_fetched() -> None:
    """`@bike4mind/cli`: branch snapshots, each following its own branch's last snapshot. The
    previous was neither the base nor in the batch, so its install code counted as new."""
    trees = {"base": BASE, "branch-a.1": NEW, "branch-b.2": NEW, "branch-b.1": NEW}
    fetched: list[str] = []
    seen: list[CodeChange] = []

    def tree_of(s: VersionSnapshot) -> dict[str, bytes]:
        fetched.append(s.ref.version)
        return trees[s.ref.version]

    class Spy:
        id = "test.spy"
        version = 1

        def evaluate_code(self, change: CodeChange) -> list[Finding]:
            seen.append(change)
            return []

    batch = PackageBatch(
        ecosystem="npm",
        name="kx",
        base=snap("base"),
        versions=(
            Candidate(change=Change(new=snap("branch-a.1"), previous=snap("base"))),
            Candidate(change=Change(new=snap("branch-b.2"), previous=snap("branch-b.1"))),
        ),
    )
    analyse_batch(batch, tree_of, CapabilityCache(None), [Spy()])
    assert fetched == ["base", "branch-a.1", "branch-b.1", "branch-b.2"]
    assert seen[1].before is not None and seen[1].added == frozenset()


def test_bundled_package() -> None:
    from kitsunox.stages.ast import bundled_package

    assert bundled_package("node_modules/a/index.js") == "a"
    assert bundled_package("dist/node_modules/@s/b/lib/x.js") == "@s/b"
    assert bundled_package("node_modules/a/node_modules/c/x.js") == "a"
    assert bundled_package("node_modules/@s") is None
    assert bundled_package("lib/node_modules") is None
    assert bundled_package("lib/x.js") is None


def test_a_partially_read_previous_is_no_base_for_a_version_read_whole() -> None:
    """Decision 0021, option B: a version read whole is compared as before partial reads, when
    its previous release (read partially now) was unread; a version read partially uses it."""
    seen: list[CodeChange] = []

    class Trees:
        def read_mode(self, s: VersionSnapshot) -> str:
            return "partial" if s.ref.version in ("base", "2.0.0") else "whole"

        def __call__(self, s: VersionSnapshot) -> dict[str, bytes]:
            return BASE if s.ref.version == "base" else NEW

    class Spy:
        id = "test.spy"
        version = 1

        def evaluate_code(self, change: CodeChange) -> list[Finding]:
            seen.append(change)
            return []

    for version in ("1.0.0", "2.0.0"):
        batch = PackageBatch(
            ecosystem="npm",
            name="kx",
            base=snap("base"),
            versions=(Candidate(change=Change(new=snap(version), previous=snap("base"))),),
        )
        analyse_batch(batch, Trees(), CapabilityCache(None), [Spy()])
    whole, partial = seen
    assert whole.before is None and whole.install_files_before is None
    assert partial.before is not None


def gates(*codes: tuple[str, str, float | None]) -> tuple[StageDecision, ...]:
    """A history of funnel decisions: (stage, code, audit rate)."""
    return tuple(
        StageDecision(stage=stage, forwarded=":pass:" in code, reason="r", code=code, audit=audit)
        for stage, code, audit in codes
    )


def test_enforce_analyses_only_what_gate2_or_an_audit_let_through() -> None:
    """W9: a version an earlier gate stopped passes through Stage 3 unchanged, with no Stage 3
    decision, but its files are still the next version's base."""
    trees = {"1.0.0": BASE, "1.0.1": NEW, "1.0.2": NEW, "1.0.3": NEW}
    g1 = ("triage", "g1:pass:new", None)
    stopped = gates(g1, ("static", "g2:drop:no-code-change:clean", None))
    audited = gates(g1, ("static", "g2:drop:no-code-change:low", 0.05))
    passed = gates(g1, ("static", "g2:pass:code-changed", None))
    batch = PackageBatch(
        ecosystem="npm",
        name="kx",
        base=snap("1.0.0"),
        versions=tuple(
            Candidate(change=Change(new=snap(v), previous=snap(p)), history=h)
            for v, p, h in (
                ("1.0.1", "1.0.0", stopped),
                ("1.0.2", "1.0.1", audited),
                ("1.0.3", "1.0.2", passed),
            )
        ),
    )
    fetched: list[str] = []

    def tree_of(s: VersionSnapshot) -> dict[str, bytes]:
        fetched.append(s.ref.version)
        return trees[s.ref.version]

    shadow = analyse_batch(batch, tree_of, CapabilityCache(None), [GainedNetwork()])
    assert [c.history[-1].stage for c in shadow.versions] == ["ast", "ast", "ast"]
    assert shadow.versions[0].history[-1].flagged  # 1.0.1 gained the network
    fetched.clear()
    enforce = analyse_batch(
        batch, tree_of, CapabilityCache(None), [GainedNetwork()], mode="enforce"
    )
    first, second, third = enforce.versions
    assert first == batch.versions[0]  # passed through as it came
    assert [c.history[-1].stage for c in (second, third)] == ["ast", "ast"]
    # 1.0.1 was not analysed, but loaded as 1.0.2's base: 1.0.2 gained nothing.
    assert second.history[-1].code == "g3:drop:no-finding" and not second.findings
    assert third.history[-1].code == "g3:drop:no-finding"
    assert fetched == ["1.0.0", "1.0.1", "1.0.2", "1.0.3"]
