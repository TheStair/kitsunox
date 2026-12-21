"""Gate 1's `young` route (step 4 W22): an update of a package first released at most
`YOUNG_DAYS` before it is read, by the first release Stage 0's packument records."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from kitsunox.core.models import (
    ArtifactRef,
    Change,
    PackageVersionRef,
    Popularity,
    PublishInfo,
    VersionSnapshot,
)
from kitsunox.core.rules import RuleContext
from kitsunox.ecosystems.npm.packument import Packument
from kitsunox.ecosystems.npm.registry import packument_key, packument_url
from kitsunox.evaluation.ledger import stage1_route
from kitsunox.stages import funnel
from kitsunox.stages.funnel import CODES, TEST_SALT, gate1, gates_fingerprint, route_code
from kitsunox.stages.ingest import write_jsonl
from kitsunox.stages.triage import (
    SMALL_UPDATE,
    YOUNG_DAYS,
    RecordedFirstReleases,
    code_route,
    recorded_first_releases,
    triage,
    triage_run,
    young_age,
)
from kitsunox.util.http import BlobStore, Snapshot, SnapshotEntry

FIRST = datetime(2026, 12, 1, tzinfo=UTC)
WINDOW = timedelta(days=YOUNG_DAYS)
BIG = 10 * 1024 * 1024
CTX = RuleContext(as_of=FIRST + timedelta(days=30))


def snap(
    version: str, published: datetime | None, *, size: int = BIG, name: str = "kx"
) -> VersionSnapshot:
    return VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name=name, version=version),
        publish=PublishInfo(published_at=published),
        manifest={"name": name, "version": version},
        artifact=ArtifactRef(url=f"https://r.test/{name}-{version}.tgz", unpacked_size=size),
    )


def update(age: timedelta, gap: timedelta = timedelta(hours=1), *, name: str = "kx") -> Change:
    """An update published `age` after the package's first release (`FIRST`), `gap` after the
    release it is diffed against; big and the same size, so no earlier route takes it."""
    released = FIRST + age
    popularity = Popularity(source="t", downloads=None, period_days=30, watched=False)
    return Change(
        new=snap("1.0.2", released, name=name),
        previous=snap("1.0.1", released - gap, name=name),
        popularity=popularity,
    )


class Lookup:
    """A `FirstRelease` that counts its calls."""

    def __init__(self, first: datetime | None = FIRST) -> None:
        self.first = first
        self.asked: list[str] = []

    def __call__(self, name: str) -> datetime | None:
        self.asked.append(name)
        return self.first


# The route ------------------------------------------------------------------------------


def test_the_route_boundaries() -> None:
    lookup = Lookup()
    assert young_age(update(WINDOW), lookup) == WINDOW  # inclusive
    assert young_age(update(timedelta(0)), lookup) == timedelta(0)
    assert young_age(update(WINDOW + timedelta(seconds=1)), lookup) is None
    assert code_route(update(WINDOW), lookup) == "young package: first release 7.0 days before"
    assert code_route(update(timedelta(hours=36)), lookup) == (
        "young package: first release 1.5 days before"
    )
    assert code_route(update(WINDOW + timedelta(seconds=1)), lookup) is None


def test_no_lookup_or_no_time_means_no_route() -> None:
    young = update(timedelta(days=1))
    assert code_route(young) is None  # the route is off without a lookup
    assert young_age(young, Lookup(None)) is None  # first release unknown
    unpublished = young.model_copy(update={"new": snap("1.0.2", None)})
    assert young_age(unpublished, Lookup()) is None
    # A first release after the release is a broken record, never read as young.
    assert young_age(young, Lookup(FIRST + timedelta(days=2))) is None


def test_an_old_previous_release_needs_no_lookup() -> None:
    """The previous release is an earlier publish, so the first release is no later: when it is
    already older than the window, the packument is never read."""
    lookup = Lookup()
    stale = update(timedelta(days=6), gap=WINDOW + timedelta(seconds=1))
    assert young_age(stale, lookup) is None and lookup.asked == []
    assert young_age(update(timedelta(days=6), gap=WINDOW), lookup) == timedelta(days=6)
    assert lookup.asked == ["kx"]
    # No previous publish time: the lookup decides.
    undated = update(timedelta(days=1))
    undated = undated.model_copy(update={"previous": snap("1.0.1", None)})
    assert young_age(undated, lookup) == timedelta(days=1)


def test_a_new_package_takes_its_own_route_and_the_young_route_comes_last() -> None:
    lookup = Lookup()
    popularity = Popularity(source="t", downloads=None, period_days=30, watched=False)
    new = Change(new=snap("1.0.0", FIRST), popularity=popularity)
    assert code_route(new, lookup) == "new package" and lookup.asked == []
    small = update(timedelta(days=1)).model_copy(
        update={"new": snap("1.0.2", FIRST + timedelta(days=1), size=1000)}
    )
    assert code_route(small, lookup) == SMALL_UPDATE  # an earlier route keeps its code
    assert lookup.asked == []


def test_triage_forwards_a_young_update_and_gate1_codes_it() -> None:
    young = triage(update(timedelta(days=2)), CTX, first_release=Lookup())
    decision = young.history[-1]
    assert decision.forwarded and decision.reason.startswith(funnel.YOUNG_REASON)
    assert decision.flagged is False  # a route, not a Stage 1 flag
    assert gate1(young).encode() == "g1:pass:young"
    old = triage(update(timedelta(days=8)), CTX, first_release=Lookup())
    assert not old.history[-1].forwarded
    assert gate1(old).encode() == "g1:drop:no-signal:clean"
    assert (
        not triage(update(timedelta(days=2)), CTX, first_release=Lookup(), route_code=False)
        .history[-1]
        .forwarded
    )


def test_the_code_and_the_ledger_route() -> None:
    assert route_code("young package: first release 2.0 days before") == "young"
    assert stage1_route("young package: first release 2.0 days before") == "young"
    assert stage1_route("no signal", "g1:pass:young", False) == "young"
    passes = list(CODES[("g1", "pass")])
    assert passes.index("young") == passes.index("small") + 1  # tried after Stage 1's routes
    assert passes.index("young") < passes.index("intel-incomplete")


def test_the_gates_fingerprint_names_the_young_route() -> None:
    assert funnel.GATES_VERSION >= 3
    assert gates_fingerprint(TEST_SALT, "shadow")["version"] == funnel.GATES_VERSION


# The recorded lookup -----------------------------------------------------------------------


def packument_doc(name: str, times: dict[str, str]) -> dict[str, Any]:
    versions = {v: {"name": name, "version": v} for v in times if v not in ("created", "modified")}
    return {"name": name, "versions": versions, "time": times}


def recorded(tmp_path: Path, docs: dict[str, object], status: int = 200) -> RecordedFirstReleases:
    store = BlobStore(tmp_path / "blobs")
    snapshot = Snapshot()
    for name, doc in docs.items():
        body = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
        snapshot.entries[packument_key(name)] = SnapshotEntry(
            url=packument_url(name),
            status=status,
            content_type="application/json",
            sha256=store.put(body),
            size=len(body),
            fetched_at=CTX.as_of,
        )
    return RecordedFirstReleases(store, snapshot)


def test_packument_first_release_counts_versions_taken_down() -> None:
    doc = packument_doc("kx", {"1.0.1": "2026-12-03T00:00:00Z", "created": "2026-12-05T00:00:00Z"})
    doc["time"]["1.0.0"] = "2026-12-01T00:00:00Z"  # listed in `time` only (taken down)
    assert Packument(doc, expected_name="kx").first_release() == FIRST
    assert Packument(packument_doc("kx", {}), expected_name="kx").first_release() is None


def test_recorded_first_releases_reads_stage0s_packument(tmp_path: Path) -> None:
    doc = packument_doc("kx", {"1.0.0": "2026-12-01T00:00:00Z", "1.0.1": "2026-12-03T00:00:00Z"})
    lookup = recorded(
        tmp_path, {"kx": doc, "bad": b"{not json", "dated": packument_doc("dated", {})}
    )
    assert lookup("kx") == FIRST
    assert lookup("gone") is None and lookup("bad") is None and lookup("dated") is None
    assert lookup.stats() == {
        "looked_up": 4,
        "unknown": {"JSONDecodeError": 1, "no time": 1, "not recorded": 1},
    }
    # One answer a name: a body deleted afterwards changes nothing in this run.
    sha = lookup.snapshot.entries[packument_key("kx")].sha256
    (tmp_path / "blobs" / sha[:2] / f"{sha}.zst").unlink()
    assert lookup("kx") == FIRST and lookup.stats()["looked_up"] == 4
    fresh = RecordedFirstReleases(lookup.store, lookup.snapshot)
    assert fresh("kx") is None and fresh.stats()["unknown"] == {"body not stored": 1}


def test_a_404_or_a_wrong_name_is_unknown(tmp_path: Path) -> None:
    assert recorded(tmp_path / "a", {"kx": {}}, status=404)("kx") is None
    other = recorded(tmp_path / "b", {"kx": packument_doc("other", {})})
    assert other("kx") is None and other.stats()["unknown"] == {"PackumentError": 1}


def test_triage_run_routes_young_updates_from_the_runs_stage0_snapshot(tmp_path: Path) -> None:
    store = BlobStore(tmp_path / "blobs")
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    assert recorded_first_releases(store, run_dir) is None  # no Stage 0 snapshot
    lookup = recorded(
        tmp_path,
        {
            "young": packument_doc("young", {"1.0.0": "2026-12-01T00:00:00Z"}),
            "old": packument_doc("old", {"1.0.0": "2026-01-01T00:00:00Z"}),
        },
    )
    lookup.snapshot.save(run_dir / "snapshot.json")
    write_jsonl(
        run_dir / "changes.jsonl",
        [update(timedelta(days=3), name="young"), update(timedelta(days=3), name="old")],
    )
    first_release = recorded_first_releases(store, run_dir)
    assert first_release is not None
    candidates, batches = triage_run(run_dir, CTX, first_release=first_release)
    codes = [c.history[-1].code for c in candidates]
    assert codes == ["g1:pass:young", "g1:drop:no-signal:clean"]
    assert [b.name for b in batches] == ["young"]
    unrouted, _ = triage_run(run_dir, CTX)  # without the lookup the route is off
    assert [c.history[-1].code for c in unrouted] == ["g1:drop:no-signal:clean"] * 2


@pytest.mark.parametrize("days", [0, 1, 6, 7])
def test_every_age_in_the_window_is_young(days: int) -> None:
    assert young_age(update(timedelta(days=days)), Lookup()) == timedelta(days=days)
