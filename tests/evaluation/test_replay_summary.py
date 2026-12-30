"""`kitsunox replay summary` (step 4 W2): M1 releases and M2 review items a day, rules,
added and removed releases, labelled releases, between two sides of the same copied runs."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

from conftest import REPORT_AS_OF, LiveVersion, run_manifest, write_live_run
from kitsunox.cli import app
from kitsunox.core.models import (
    Candidate,
    Change,
    Evidence,
    EvidenceKind,
    Finding,
    PackageVersionRef,
    Popularity,
    PublishInfo,
    Severity,
    VersionSnapshot,
    Window,
)
from kitsunox.evaluation.labels import LabelSet, MalwareLabel
from kitsunox.evaluation.replay_run import REPLAY_LOG, ReplayRun
from kitsunox.evaluation.replay_summary import (
    Release,
    SideSource,
    feed_hours,
    fingerprint,
    mask_versions,
    render,
    review_items,
    summarize,
)

DAY = date(2026, 12, 17)


def release(
    name: str,
    version: str,
    *,
    run: str = "20261217T050000Z-npm",
    day: date = DAY,
    repo: str | None = "https://github.com/o/r",
    evidence: tuple[tuple[str, str, str], ...] = (("npm.install-download", "package.json", "x"),),
    follow_on: bool = False,
    previous: str | None = None,
) -> Release:
    return Release(
        name=name,
        version=version,
        run_id=run,
        day=day,
        via="funnel",
        score=3.0,
        deciding=tuple(sorted({e[0] for e in evidence})),
        rules=(),
        fingerprint=evidence,
        repository=repo,
        previous=previous,
        follow_on=follow_on,
    )


def keyed(*releases: Release) -> dict[str, Release]:
    return {r.key: r for r in releases}


def test_a_burst_with_identical_evidence_is_one_item() -> None:
    burst = keyed(
        *(release(f"@o/pkg-{i}", "1.0.0") for i in range(5)),
        *(release("@o/pkg-0", f"1.0.{i}") for i in range(1, 6)),
    )
    items = review_items(burst)
    assert len(items) == 1 and len(next(iter(items.values()))) == 10  # every release listed


def test_a_follow_on_chain_is_one_item_across_days() -> None:
    chain = keyed(
        release("kx", "1.0.0", day=DAY),
        release(
            "kx",
            "1.0.1",
            run="20261218T050000Z-npm",
            day=DAY + timedelta(days=1),
            evidence=(("correlate.follow-on", "x.js", "y"),),
            follow_on=True,
            previous="kx@1.0.0",
        ),
        release(
            "kx",
            "1.0.2",
            run="20261218T060000Z-npm",
            day=DAY + timedelta(days=1),
            evidence=(("correlate.follow-on", "x.js", "z"),),
            follow_on=True,
            previous="kx@1.0.1",
        ),
    )
    assert list(review_items(chain).values()) == [["kx@1.0.0", "kx@1.0.1", "kx@1.0.2"]]
    # A follow-on whose parent this side did not report is an item of its own.
    orphan = keyed(chain["kx@1.0.2"])
    assert len(review_items(orphan)) == 1


def test_one_repository_with_different_evidence_is_two_items_and_no_repo_never_joins() -> None:
    two = keyed(
        release("a", "1.0.0", evidence=(("npm.install-hook", "package.json", "x"),)),
        release("b", "1.0.0", evidence=(("static.exfil-endpoint", "i.js", "y"),)),
    )
    assert len(review_items(two)) == 2
    # The same evidence without a repository, or on another day, stays apart.
    apart = keyed(
        release("a", "1.0.0", repo=None),
        release("b", "1.0.0", repo=None),
        release("c", "1.0.0", day=DAY + timedelta(days=1), run="20261218T050000Z-npm"),
        release("d", "1.0.0", evidence=()),
        release("e", "1.0.0", evidence=()),
    )
    assert len(review_items(apart)) == 5
    # The same package on one day is one item whatever its evidence.
    same = keyed(
        release("a", "1.0.0", evidence=(("npm.install-hook", "package.json", "x"),)),
        release("a", "1.0.1", evidence=(("static.exfil-endpoint", "i.js", "y"),)),
    )
    assert len(review_items(same)) == 1


def _candidate(version: str, snippet: str) -> Candidate:
    snap = VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name="kx", version=version),
        publish=PublishInfo(published_at=REPORT_AS_OF, publisher="a"),
        manifest={},
    )
    finding = Finding(
        rule_id="npm.install-download",
        rule_version=6,
        severity=Severity.MEDIUM,
        weight=3.0,
        title="t",
        explanation="e",
        evidence=(
            Evidence(kind=EvidenceKind.MANIFEST_FIELD, path="package.json", snippet=snippet),
        ),
    )
    low = finding.model_copy(update={"rule_id": "static.network", "severity": Severity.LOW})
    return Candidate(
        change=Change(
            new=snap,
            previous=None,
            popularity=Popularity(source="t", downloads=None, period_days=30, watched=False),
        ),
        findings=(finding, low),
    )


def test_the_fingerprint_masks_versions_and_keeps_only_deciding_findings() -> None:
    one = fingerprint(_candidate("1.2.3", "curl https://example.invalid/kx-1.2.3/v1.2.3.tgz"))
    two = fingerprint(_candidate("1.2.4", "curl https://example.invalid/kx-1.2.4/v1.2.4.tgz"))
    assert one == two and len(one) == 1 and one[0][0] == "npm.install-download"
    assert mask_versions("pkg@10.0.0-beta.1 and 2.0.0") == "pkg@<v> and <v>"


def test_feed_hours_count_each_runs_own_part_of_the_window() -> None:
    start = datetime(2026, 12, 17, 4, tzinfo=UTC)
    manifests = {
        f"r{i}": run_manifest(
            f"r{i}",
            as_of=start + timedelta(hours=i + 1),
            window=Window(
                start=start + timedelta(hours=i, minutes=-15 if i else 0),
                end=start + timedelta(hours=i + 1),
            ),
        )
        for i in range(3)
    }
    hours = feed_hours(manifests)
    assert hours == {"r0": 1.0, "r1": 1.0, "r2": 1.0}
    assert feed_hours({"r1": manifests["r1"]}) == {"r1": 1.25}
    # The parts of one run, and the slices of a catch-up, share its window (decision 0054).
    parts = {f"s{i}": manifests["r1"].model_copy(update={"run_id": f"s{i}"}) for i in range(3)}
    assert feed_hours(parts) == {"s0": 1.25, "s1": 0.0, "s2": 0.0}


def _side(
    root: Path, versions_by_run: dict[str, list[LiveVersion]], funnel: str = "shadow"
) -> Path:
    for i, (run_id, versions) in enumerate(sorted(versions_by_run.items())):
        write_live_run(
            root / "runs",
            run_id,
            versions,
            as_of=REPORT_AS_OF + timedelta(hours=i),
            funnel=funnel,
        )
    return root


def test_a_shadow_mode_gate_loss_counts_in_m1_and_m2_and_an_audit_draw_apart(
    tmp_path: Path,
) -> None:
    """Ultrareview of #7, finding 10: on a shadow run a report the gates would drop (`via`
    audit, no audit draw) counts in M1 and M2 (so a cut that removes it shows as removed) and
    is counted as a shadow-mode gate loss; a report only an audit draw makes stays apart. On
    an enforce run every `via` audit is an audit draw, as decided (decision 0030)."""
    medium = (("npm.install-download", Severity.MEDIUM),)

    def v(name: str, entered: str | None, via: str) -> LiveVersion:
        return LiveVersion(
            name=name,
            g1="g1:pass:signal",
            reported=True,
            entered=entered,  # type: ignore[arg-type]
            via=via,  # type: ignore[arg-type]
            rules=medium,
            score=3.0,
        )

    run = "20261029T210500Z-npm"
    versions = [
        v("kx-lost", None, "audit"),
        v("kx-drawn", "audit", "audit"),
        v("kx", "gates", "funnel"),
    ]
    shadow = _side(tmp_path / "shadow", {run: versions})
    result = summarize(SideSource("live", shadow, live=True), SideSource("c", shadow, live=True))
    side = result.candidate
    assert (side.releases, side.shadow_lost, side.audit_only, side.items) == (2, 1, 1, 2)
    text = render(result)
    assert "| of them, shadow-mode gate losses (enforce would not report) | 1 | 1 |" in text
    # The same lines from an enforce run: `via` audit is the audit's (enforce never
    # correlates a drop no draw carries on; this one stands for a chained follow-on).
    enforce = _side(tmp_path / "enforce", {run: versions}, funnel="enforce")
    side = summarize(
        SideSource("live", enforce, live=True), SideSource("c", enforce, live=True)
    ).candidate
    assert (side.releases, side.shadow_lost, side.audit_only) == (1, 0, 2)


def test_summary_compares_two_sides_and_lists_labelled_releases(tmp_path: Path) -> None:
    def v(
        name: str, version: str, reported: bool, rules: tuple[tuple[str, Severity], ...] = ()
    ) -> LiveVersion:
        return LiveVersion(
            name=name,
            version=version,
            g1="g1:pass:signal",
            reported=reported,
            entered="gates" if reported else None,
            via="funnel" if reported else None,
            rules=rules,
            score=3.0 if reported else 0.0,
        )

    medium = (("npm.install-download", Severity.MEDIUM),)
    runs = ("20261029T210500Z-npm", "20261029T220500Z-npm")
    base = _side(
        tmp_path / "base",
        {
            runs[0]: [v("kx-a", "1.0.0", True, medium), v("kx-mal", "6.6.6", False)],
            runs[1]: [v("kx-a", "1.0.0", True, medium), v("kx-b", "2.0.0", True, medium)],
        },
    )
    candidate = _side(
        tmp_path / "cand",
        {
            runs[0]: [
                v("kx-a", "1.0.0", True, medium),
                v("kx-mal", "6.6.6", True, (("static.exfil-endpoint", Severity.HIGH),)),
            ],
            runs[1]: [v("kx-a", "1.0.0", True, medium), v("kx-b", "2.0.0", False, ())],
        },
    )
    labels = LabelSet(
        ecosystem="npm",
        source="test",
        fetched_at=REPORT_AS_OF + timedelta(days=1),
        source_sha256="0" * 64,
        labels={
            "kx-mal": (MalwareLabel(id="MAL-2026-1", published=REPORT_AS_OF, versions=("6.6.6",)),)
        },
    )
    (candidate / "labels" / "npm").mkdir(parents=True)
    (candidate / "labels" / "npm" / f"{labels.id}.json").write_text(labels.model_dump_json())

    result = summarize(SideSource("live", base, live=True), SideSource("w3", candidate, live=True))
    assert result.runs == runs and result.labels == labels.id
    assert (result.base.releases, result.candidate.releases) == (2, 2)  # kx-a once
    assert [c.release for c in result.added] == ["kx-mal@6.6.6"]
    assert [c.release for c in result.removed] == ["kx-b@2.0.0"]
    assert result.base.labelled_missed == ("kx-mal@6.6.6",)
    assert result.candidate.labelled_reported == ("kx-mal@6.6.6",)
    rules = {r.rule: r for r in result.candidate.rules}
    assert rules["static.exfil-endpoint"].alone_marginal == 1
    assert rules["npm.install-download"].fires == 1  # kx-a, one release in two runs
    assert result.candidate.per_run[0].releases == 2 and result.candidate.per_run[1].releases == 0
    assert result.candidate.m1 == 24.0  # 2 releases in 2 feed-hours
    text = render(result)
    assert "| M1, releases a day | 24 | 24 |" in text and "`kx-mal@6.6.6`" in text


def test_the_summary_command_compares_a_workspace_with_the_ticks(tmp_path: Path) -> None:
    run = "20261029T210500Z-npm"
    workspace = _side(tmp_path / "ws", {run: [LiveVersion(name="kx", reported=True, score=6.0)]})
    out = tmp_path / "notes" / "summary.json"
    args = ["replay", "summary", str(workspace)]
    no_replays = CliRunner().invoke(app, args)
    assert no_replays.exit_code == 2 and "no run in both" in no_replays.output
    record = ReplayRun(
        run_id=run,
        as_of=REPORT_AS_OF,
        label="w2",
        started=REPORT_AS_OF,
        minutes=1.0,
        timings={"static": 120.0},
        offline={"refused": {"tarball": 2}, "gone": {}, "reasked": {}},
        indexed=1,
        summary="s",
        pipeline={},
    )
    (workspace / REPLAY_LOG).write_bytes(record.model_dump_json().encode() + b"\n")
    unknown = CliRunner().invoke(app, [*args, "--run", "20261029T230500Z-npm"])
    assert unknown.exit_code == 2 and "not in both sides" in unknown.output
    result = CliRunner().invoke(app, [*args, "--run", run, "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert out.exists() and out.with_suffix(".md").exists()
    assert "Added: 0; removed: 0." in result.output
    assert "| not evaluated (offline) | 0 | gone 0, reasked 0, refused 2 |" in result.output
    assert "| minutes per feed-hour | 0 | static 2 |" in result.output  # 120 s in 1 hour
