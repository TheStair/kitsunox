"""The wide read (step 4 M1, decision 0043): a hookless version over `HOOKLESS_STREAM_MAX` of a
new or young package, or of one gate 1's known routes read, is read partially up to
`WIDE_STREAM_MAX`. The sizes are the four over-cap live misses of 2026-12-17..27."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from kitsunox.core.models import (
    ArtifactRef,
    Candidate,
    Change,
    PackageVersionRef,
    PublishInfo,
    StageDecision,
    VersionSnapshot,
)
from kitsunox.stages.intel import TRIAGE_INFO
from kitsunox.stages.static import (
    HOOKLESS_STREAM_MAX,
    WIDE_INFO,
    WIDE_STREAM_MAX,
    WIDE_YOUNG_DAYS,
    ArtifactFiles,
    Unavailable,
    recorded_wide,
    wide_packages,
    wide_reason,
)
from kitsunox.util.archive import ArtifactTree

FIRST = datetime(2026, 12, 6, 16, 39, tzinfo=UTC)
TERMTINT = 142_986_604  # `termtint@1.0.2`, the largest
RASTER_SVG = 86_390_404
DISJUKR = 69_597_539
SOCIAL_DL = 65_560_767


def snap(
    name: str, version: str, published: datetime, size: int, *, hook: bool = False
) -> VersionSnapshot:
    manifest: dict[str, object] = {"name": name, "version": version}
    if hook:
        manifest["scripts"] = {"postinstall": "node setup.js"}
    return VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name=name, version=version),
        publish=PublishInfo(published_at=published),
        manifest=manifest,
        artifact=ArtifactRef(url=f"https://r.test/{name}-{version}.tgz", unpacked_size=size),
    )


def candidate(
    name: str,
    size: int,
    *,
    age: timedelta = timedelta(days=1),
    gap: timedelta | None = timedelta(hours=6),
    reason: str = "unpacked size grew by 70000 bytes",
    hook: bool = False,
) -> Candidate:
    """A version published `age` after `FIRST`; an update `gap` after its previous release (a
    new package with `gap` None)."""
    published = FIRST + age
    previous = None if gap is None else snap(name, "1.0.0", published - gap, size)
    change = Change(new=snap(name, "1.0.1", published, size, hook=hook), previous=previous)
    decision = StageDecision(stage="triage", forwarded=True, reason=reason)
    return Candidate(change=change, history=(decision,))


def first_release(name: str) -> datetime | None:
    return FIRST


def test_the_cap_is_the_smallest_mib_that_holds_the_four_misses() -> None:
    sizes = (TERMTINT, RASTER_SVG, DISJUKR, SOCIAL_DL)
    assert all(HOOKLESS_STREAM_MAX < s <= WIDE_STREAM_MAX for s in sizes)
    assert max(sizes) > WIDE_STREAM_MAX - (1 << 20)


def test_new_packages_and_known_routes_are_read_wide() -> None:
    """`raster-svg@1.0.0` and `termtint@1.0.0` were new; `social-dl@2.4.8` is read by the
    labelled-account route."""
    new = candidate("raster-svg", RASTER_SVG, gap=None, reason="new package")
    assert wide_reason(new, None) == "new"
    routed = candidate(
        "social-dl",
        SOCIAL_DL,
        age=timedelta(days=500),
        reason="labelled account: plogme published plogme (MAL-2026-1)",
    )
    assert wide_reason(routed, None) == "labelled-account"


def test_young_packages_are_read_wide_up_to_14_days() -> None:
    """`termtint` 1.0.1 / 1.0.2 were 2-3 days old; `@disjukr/execute@0.2.7` 13.4 days."""
    assert wide_reason(candidate("termtint", TERMTINT, age=timedelta(days=3)), first_release) == (
        "first release 3.0 days before"
    )
    disjukr = candidate("@disjukr/execute", DISJUKR, age=timedelta(days=13.4))
    assert wide_reason(disjukr, first_release) == "first release 13.4 days before"
    edge = candidate("x", DISJUKR, age=timedelta(days=WIDE_YOUNG_DAYS))
    assert wide_reason(edge, first_release) is not None
    old = candidate("x", DISJUKR, age=timedelta(days=WIDE_YOUNG_DAYS, seconds=1))
    assert wide_reason(old, first_release) is None
    assert wide_reason(disjukr, None) is None  # no packuments: not known young


def test_an_old_previous_release_needs_no_packument() -> None:
    asked: list[str] = []

    def lookup(name: str) -> datetime | None:
        asked.append(name)
        return FIRST

    stale = candidate("x", DISJUKR, age=timedelta(days=10), gap=timedelta(days=15))
    assert wide_reason(stale, lookup) is None and asked == []


@pytest.mark.parametrize(
    ("size", "hook"),
    [
        (HOOKLESS_STREAM_MAX, False),  # read partially anyway
        (WIDE_STREAM_MAX + 1, False),  # over the wide cap too
        (RASTER_SVG, True),  # a hooked version is read partially up to 1 GiB already
    ],
)
def test_only_hookless_versions_in_the_band_are_marked(size: int, hook: bool) -> None:
    new = candidate("raster-svg", size, gap=None, reason="new package", hook=hook)
    assert wide_reason(new, first_release) is None


def test_an_old_package_with_no_route_is_not_read_wide() -> None:
    """`social-dl@2.4.7`: first released 18 months before, routed only as grown."""
    old = candidate("social-dl", SOCIAL_DL, age=timedelta(days=500))
    assert wide_reason(old, first_release) is None


OPENCODE = 136_882_163  # `opencode-skills-collection@5.0.14`, an OSV record since October


@pytest.mark.parametrize(
    "reason",
    [
        "unpacked size grew by 588088 bytes",  # what the live run recorded for it
        "watched package",
        "unpacked size unknown",
        "batch sibling",
        "rules: npm.version.jump",
        "signal: npm.dependency.known-malware",
        "intel-incomplete",
    ],
)
@pytest.mark.parametrize(
    ("known_reason", "code"),
    [
        ("labelled package: MAL-2026-18193", "labelled"),
        ("near a labelled name: @a/x (MAL-2026-1)", "labelled-name"),
        ("labelled account: eve published y (MAL-2026-1)", "labelled-account"),
        ("reported package: 5.0.9 in run 20261220T000000Z-npm", "reported"),
    ],
)
def test_a_known_condition_counts_whichever_route_was_recorded_first(
    reason: str, known_reason: str, code: str
) -> None:
    """`opencode-skills-collection@5.0.14` grew, so Stage 1 never tried its known routes."""
    old = candidate("opencode-skills-collection", OPENCODE, age=timedelta(days=300), reason=reason)
    assert wide_reason(old, first_release) is None  # without the lookup, as before
    assert wide_reason(old, first_release, lambda _: known_reason) == code
    assert wide_reason(old, first_release, lambda _: None) is None
    assert wide_packages([old], first_release, lambda _: known_reason) == {
        "opencode-skills-collection": code
    }


def test_known_conditions_are_asked_only_for_what_nothing_else_marks() -> None:
    def unasked(change: Change) -> str | None:
        raise AssertionError(change.new.ref)

    young = candidate("termtint", TERMTINT, age=timedelta(days=3))
    assert wide_reason(young, first_release, unasked) == "first release 3.0 days before"
    new = candidate("raster-svg", RASTER_SVG, gap=None, reason="new package")
    assert wide_reason(new, None, unasked) == "new"
    small = candidate("x", HOOKLESS_STREAM_MAX, age=timedelta(days=300))
    assert wide_reason(small, None, unasked) is None


class Partial:
    """An ecosystem that streams: records what it was asked to read partially."""

    name = "npm"

    def __init__(self) -> None:
        self.partial: list[str] = []

    def fetch_artifact(self, artifact: ArtifactRef) -> ArtifactTree:
        raise AssertionError("not read whole")

    def fetch_artifact_partial(self, artifact: ArtifactRef, policy: object) -> ArtifactTree:
        self.partial.append(artifact.url)
        return ArtifactTree(files={"index.js": b"module.exports = 1\n"})


def test_artifact_files_reads_a_marked_package_and_its_base_up_to_the_wide_cap() -> None:
    ecosystem = Partial()
    files = ArtifactFiles(ecosystem, wide={"termtint"})  # type: ignore[arg-type]
    version = snap("termtint", "1.0.2", FIRST, TERMTINT)
    base = snap("termtint", "1.0.1", FIRST, TERMTINT - 1)
    assert files.read_mode(version) == files.read_mode(base) == "partial"
    assert not isinstance(files(version), Unavailable)
    other = snap("other", "1.0.2", FIRST, TERMTINT)
    assert files(other) == Unavailable(reason=f"declared unpacked size {TERMTINT} bytes")
    too_big = snap("termtint", "1.0.3", FIRST, WIDE_STREAM_MAX + 1)
    assert files.read_mode(too_big) is None
    assert ecosystem.partial == ["https://r.test/termtint-1.0.2.tgz"]
    # Without the mark, as before decision 0043.
    assert ArtifactFiles(ecosystem).read_mode(version) is None  # type: ignore[arg-type]


def test_stage1_records_the_marked_packages_for_stages_2_and_3(tmp_path: Path) -> None:
    assert WIDE_INFO[0] == TRIAGE_INFO
    marked = wide_packages(
        [
            candidate("raster-svg", RASTER_SVG, gap=None, reason="new package"),
            candidate("raster-svg", RASTER_SVG, reason="batch sibling"),
            candidate("small", 1000, gap=None, reason="new package"),
            candidate("termtint", TERMTINT, age=timedelta(days=3)),
        ],
        first_release,
    )
    assert marked == {"raster-svg": "new", "termtint": "first release 3.0 days before"}
    assert recorded_wide(tmp_path) == frozenset()  # a run from before: nothing
    info = {"wide_reads": {"max_bytes": WIDE_STREAM_MAX, "packages": marked}}
    (tmp_path / TRIAGE_INFO).write_text(json.dumps(info))
    assert recorded_wide(tmp_path) == {"raster-svg", "termtint"}
    (tmp_path / TRIAGE_INFO).write_text("[")
    assert recorded_wide(tmp_path) == frozenset()
