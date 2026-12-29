"""Stage 1's intel (`stages/intel.py`, decision 0029): the intel rules run in Stage 1 with
the same findings they gave in Stage 4, their dependency lookups (plan, caps, retries,
failures), and Stage 4's lookups of undeclared packages, which share the caps and reuse Stage
1's answers. Most dependency-lookup tests moved here from `test_review.py`: they run Stage 1's
intel and then Stage 4 over the same versions, as a tick does."""

import json
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from conftest import Router
from kitsunox.core.models import (
    Candidate,
    Change,
    Evidence,
    EvidenceKind,
    Finding,
    PackageVersionRef,
    PublishInfo,
    Severity,
    VersionSnapshot,
    Window,
)
from kitsunox.core.run import DataDir, RunManifest
from kitsunox.core.watchlist import WatchEntry, Watchlist
from kitsunox.ecosystems.npm.packument import Packument
from kitsunox.ecosystems.npm.registry import packument_key, packument_url
from kitsunox.ecosystems.npm.rules.correlate import INTEL_RULE_IDS, INTEL_RULES
from kitsunox.evaluation.labels import AffectedRange, LabelSet, MalwareLabel
from kitsunox.stages.correlate import (
    CORRELATE_INFO,
    NOT_EVALUATED,
    OUTAGE_MIN,
    CorrelationContext,
    CorrelationRule,
    correlate_run,
)
from kitsunox.stages.ingest import write_jsonl
from kitsunox.stages.intel import (
    MAX_DEPENDENCY_LOOKUPS,
    MAX_LOOKUPS_PER_RELEASE,
    TRIAGE_INFO,
    NpmDependencyLookup,
    dependency_cap,
    dependency_record,
    intel,
    registry_records,
    run_watchlist,
)
from kitsunox.stages.review import CORRELATION_RULES, repo_lookup
from kitsunox.util.files import atomic_write
from kitsunox.util.http import (
    BlobStore,
    FetchMode,
    HttpFetcher,
    RetryPolicy,
    Snapshot,
    SnapshotEntry,
)

ATTEMPTS = 2  # the fetcher's own attempts per request
DEP_AS_OF = datetime(2026, 10, 29, 12, tzinfo=UTC)


def offline() -> httpx.Client:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"unexpected request: {request.url}")

    return httpx.Client(transport=httpx.MockTransport(refuse))


@dataclass
class Ran:
    results: tuple[Candidate, ...]  # Stage 4's output
    snapshot: Snapshot  # Stage 1's requests (`triage-snapshot.json`)
    info: dict[str, Any]  # `triage.json`'s `dependency_lookups`
    stage4_snapshot: Snapshot


def fetcher_for(
    tmp_path: Path, client: httpx.Client, snapshot: Snapshot | None = None
) -> HttpFetcher:
    return HttpFetcher(
        store=BlobStore(tmp_path / "blobs"),
        snapshot=snapshot if snapshot is not None else Snapshot(),
        mode=FetchMode.RECORD if snapshot is None else FetchMode.REPLAY,
        client=client,
        retry=RetryPolicy(max_attempts=ATTEMPTS),
    )


def run_stages_1_and_4(
    tmp_path: Path,
    candidates: list[Candidate],
    client: httpx.Client,
    *,
    snapshot: Snapshot | None = None,
    cap: int | None = MAX_DEPENDENCY_LOOKUPS,
    workers: int = 8,
    known_bad: LabelSet | None = None,
    watchlist: Watchlist | None = None,
) -> Ran:
    """Stage 1's intel over `candidates` (as triaged, never routed), recording (or, given
    Stage 1's snapshot, replaying) its lookups, then Stage 4 over its output with the
    undeclared lookups (recording, through the same client), as `collect` runs them."""
    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    stage1 = fetcher_for(tmp_path, client, snapshot)
    ctx = CorrelationContext(
        as_of=DEP_AS_OF,
        known_bad=known_bad,
        watchlist=watchlist,
        dependencies=NpmDependencyLookup(stage1, cap=cap, names="declared"),
    )
    triaged, info = intel(candidates, ctx, INTEL_RULES, workers=workers)
    write_jsonl(run_dir / "triage.jsonl", triaged)
    atomic_write(run_dir / TRIAGE_INFO, json.dumps(info, indent=2).encode())
    (run_dir / "ast.jsonl").write_bytes(b"")
    stage4 = fetcher_for(tmp_path, client)
    ctx4 = CorrelationContext(
        as_of=DEP_AS_OF,
        watchlist=watchlist,
        dependencies=NpmDependencyLookup(
            stage4, cap=cap, names="undeclared", earlier=stage1.snapshot
        ),
    )
    results = correlate_run(
        run_dir, ctx4, CORRELATION_RULES, repo=repo_lookup(stage4), workers=workers, intel=info
    )
    stage4.close()  # the client both used
    lookups = info["dependency_lookups"]
    assert isinstance(lookups, dict)
    return Ran(tuple(results), stage1.snapshot, lookups, stage4.snapshot)


def run_dependencies(
    tmp_path: Path,
    candidates: list[Candidate],
    client: httpx.Client,
    *,
    snapshot: Snapshot | None = None,
    cap: int | None = MAX_DEPENDENCY_LOOKUPS,
    workers: int = 8,
) -> tuple[tuple[Candidate, ...], Snapshot, dict[str, Any]]:
    """`run_stages_1_and_4`: Stage 4's results, Stage 1's snapshot and `triage.json`'s
    `dependency_lookups`."""
    ran = run_stages_1_and_4(
        tmp_path, candidates, client, snapshot=snapshot, cap=cap, workers=workers
    )
    return ran.results, ran.snapshot, ran.info


def stage4_lookups(tmp_path: Path) -> dict[str, Any]:
    info = json.loads((tmp_path / "run" / CORRELATE_INFO).read_bytes())
    lookups: dict[str, Any] = info["dependency_lookups"]
    return lookups


def dependent(name: str, *deps: str, update: bool = False) -> Candidate:
    """A new package `name` (or, with `update`, a new version of it) published by `me` an hour
    before `DEP_AS_OF`, depending on `deps`; never routed, so Stage 4 doesn't compare it with a
    repository."""
    snapshot = VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name=name, version="1.0.1"),
        publish=PublishInfo(
            published_at=DEP_AS_OF - timedelta(hours=1), publisher="me", maintainers=("me",)
        ),
        manifest={"dependencies": dict.fromkeys(deps, "^1.0.0")},
    )
    previous = None
    if update:
        previous = snapshot.model_copy(
            update={
                "ref": snapshot.ref.model_copy(update={"version": "1.0.0"}),
                "manifest": {},
            }
        )
    return Candidate(change=Change(new=snapshot, previous=previous))


def serve_packument(router: Router, name: str, *, hours_old: float = 20) -> str:
    first = (DEP_AS_OF - timedelta(hours=hours_old)).isoformat()
    people = [{"name": "stranger"}]
    url = packument_url(name)
    router.add_json(
        url,
        {
            "name": name,
            "maintainers": people,
            "time": {"created": first, "1.0.0": first},
            "versions": {"1.0.0": {"name": name, "maintainers": people}},
        },
    )
    return url


def dependency_findings(candidate: Candidate) -> list[tuple[str, str]]:
    return [
        (f.severity.value, f.explanation)
        for f in candidate.findings
        if f.rule_id == "npm.dependency.fresh-foreign"
    ]


def test_dependency_lookup_is_recorded_once_per_name(tmp_path: Path, router: Router) -> None:
    url = serve_packument(router, "fresh-dep")
    candidates = [dependent(f"app-{i}", "fresh-dep") for i in range(5)]
    results, snapshot, info = run_dependencies(tmp_path, candidates, router.client())
    assert router.requests.count(url) == 1  # one request for the run, however many dependents
    assert f"GET {url} accept=application/json" in snapshot.entries  # the key Stage 0 uses
    for result in results:
        ((severity, text),) = dependency_findings(result)
        assert severity == "medium" and "first published 19.0 hours before" in text
        assert result.history[-1].forwarded
    assert info == {
        "cap": MAX_DEPENDENCY_LOOKUPS,
        "per_release": MAX_LOOKUPS_PER_RELEASE,
        "names": 1,
        "undeclared": 0,
        "capped": 0,
        "releases_limited": 0,
        "looked_up": 1,
        "found": 1,
        "missing": 0,
        "failed": 0,
        "first_pass": 0,
        "requests": 1,
        "failed_requests": 0,
        "retry_passes": 0,
        "retry_skipped": None,
        "still_failing": 0,
        "versions_not_evaluated": 0,
        "errors": {},
    }


def test_dependency_lookup_replays_byte_identically(tmp_path: Path, router: Router) -> None:
    serve_packument(router, "fresh-dep")
    serve_packument(router, "old-dep", hours_old=24 * 400)
    candidates = [dependent("app", "fresh-dep", "old-dep", "missing-dep"), dependent("b", "x")]
    recorded, snapshot, info = run_dependencies(tmp_path, candidates, router.client())
    assert info["found"] == 2 and info["missing"] == 2
    # The 404s are what the run recorded: a finding now, and the same one in the replay.
    for result, name in zip(recorded, ("missing-dep", "x"), strict=True):
        (found,) = (f for f in result.findings if f.rule_id == "npm.dependency.missing")
        assert f"`{name}`" in found.explanation and result.history[-1].forwarded
    correlated = (tmp_path / "run" / "correlate.jsonl").read_bytes()
    correlate_json = (tmp_path / "run" / CORRELATE_INFO).read_bytes()
    snapshot.save(tmp_path / "triage-snapshot.json")
    saved = Snapshot.load(tmp_path / "triage-snapshot.json")
    replayed, _, replay_info = run_dependencies(tmp_path, candidates, offline(), snapshot=saved)
    assert replayed == recorded
    assert (tmp_path / "run" / "correlate.jsonl").read_bytes() == correlated
    # The same counts, except that a replay sends no requests (like repository lookups).
    assert (info["requests"], replay_info["requests"]) == (4, 0)
    recorded_json = json.loads(correlate_json)
    recorded_json["intel"]["dependency_lookups"]["requests"] = 0
    assert json.loads((tmp_path / "run" / CORRELATE_INFO).read_bytes()) == recorded_json


def test_a_stub_only_dependency_is_missing_end_to_end(tmp_path: Path, router: Router) -> None:
    """Step 4 W17: the registry answers 200 with only a `0.0.0-stage` stub, created by the
    dependent's own account. Stage 1 reports it as missing (it was FOUND, v4 saw nothing),
    Stage 4 reports the version, and a replay of the recorded lookup reads the same."""
    stamp = (DEP_AS_OF - timedelta(hours=2)).isoformat()
    router.add_json(
        packument_url("payload-dep"),
        {
            "name": "payload-dep",
            "maintainers": [{"name": "me"}],
            "time": {"created": stamp, "modified": stamp, "0.0.0-stage": stamp},
            "versions": {
                "0.0.0-stage": {
                    "name": "payload-dep",
                    "version": "0.0.0-stage",
                    "stub": True,
                    "_npmUser": {"name": "me"},
                    "maintainers": [{"name": "me"}],
                }
            },
        },
    )
    candidates = [dependent("wrapper", "payload-dep")]
    recorded, snapshot, info = run_dependencies(tmp_path, candidates, router.client())
    assert (info["found"], info["missing"]) == (1, 0)
    (result,) = recorded
    (found,) = (f for f in result.findings if f.rule_id == "npm.dependency.missing")
    assert found.severity is Severity.MEDIUM and found.rule_version == 6
    assert "`payload-dep` (only registry placeholders: 0.0.0-stage)" in found.explanation
    assert not any(f.rule_id == "npm.dependency.fresh-foreign" for f in result.findings)
    assert result.history[-1].forwarded
    replayed, _, _ = run_dependencies(tmp_path, candidates, offline(), snapshot=snapshot)
    assert replayed == recorded


def test_an_unpublished_dependency_records_when() -> None:
    """Step 4 W17: npm keeps an unpublished package's version times and says when it went."""
    when = "2026-12-18T02:10:50.808Z"
    times: dict[str, Any] = {
        "created": "2026-12-18T02:06:34.053Z",
        "0.0.1": "2026-12-18T02:09:14.026Z",
        "unpublished": {"time": when, "versions": ["0.0.1"]},
    }
    doc: dict[str, Any] = {"name": "gone", "time": times}
    record = dependency_record(Packument(doc, expected_name="gone"))
    assert record.unpublished_at == datetime(2026, 12, 18, 2, 10, 50, 808000, tzinfo=UTC)
    assert [(v.version, v.accounts, v.placeholder) for v in record.versions] == [
        ("0.0.1", (), False)
    ]
    listed = {**doc, "versions": {"0.0.1": {"name": "gone"}}}
    assert dependency_record(Packument(listed, expected_name="gone")).unpublished_at is None
    broken = {**doc, "time": {**times, "unpublished": "yes"}}
    assert dependency_record(Packument(broken, expected_name="gone")).unpublished_at is None


def test_dependency_network_failure_is_not_evaluated(tmp_path: Path, router: Router) -> None:
    url = serve_packument(router, "fresh-dep")
    router.offline.add(url)
    candidates = [dependent("app", "fresh-dep"), dependent("other", "fresh-dep")]
    results, snapshot, info = run_dependencies(tmp_path, candidates, router.client())
    # One back-off per pass, whatever the number of dependents: the first pass and one retry,
    # which recovered nothing, so no second retry.
    assert router.requests.count(url) == 2 * ATTEMPTS
    for result in results:
        ((severity, text),) = dependency_findings(result)
        assert severity == "info" and text.startswith(NOT_EVALUATED)
        assert not result.history[-1].forwarded  # not reported, and not "checked and clean"
        # A network failure is never a missing package (decision 0009).
        assert not any(f.rule_id == "npm.dependency.missing" for f in result.findings)
    assert f"GET {url} accept=application/json" not in snapshot.entries
    assert info["failed"] == info["still_failing"] == 1
    assert (info["first_pass"], info["requests"], info["failed_requests"]) == (1, 1, 1)
    assert info["retry_passes"] == 1 and info["retry_skipped"] is None
    assert info["versions_not_evaluated"] == 2
    assert info["errors"] == {
        "fresh-dep": f"GET {url} failed after 2 attempts: ConnectError: network is unreachable"
    }
    # A replay of the failed run reads the same (a replay miss is also "not fetched").
    correlated = (tmp_path / "run" / "correlate.jsonl").read_bytes()
    run_dependencies(tmp_path, candidates, offline(), snapshot=snapshot)
    assert (tmp_path / "run" / "correlate.jsonl").read_bytes() == correlated


def test_dependency_server_errors_and_malformed(tmp_path: Path, router: Router) -> None:
    router.add_bytes(packument_url("broken"), b"<html>captive portal</html>")
    router.add_json(packument_url("other-name"), {"name": "someone-else"})
    router.add_bytes(packument_url("down"), b"", status=503)
    candidates = [dependent("app", "broken", "down", "gone", "other-name")]
    (result,), _, info = run_dependencies(tmp_path, candidates, router.client())
    # A document that isn't the packument is not evaluated (not silently clean) and not
    # retried; a 503 that persists is retried, then not evaluated; a 404 gives nothing.
    found = dependency_findings(result)
    assert [s for s, _ in found] == ["info"] * 3
    assert [t.split("`")[1] for _, t in found] == ["broken", "down", "other-name"]
    assert router.requests.count(packument_url("broken")) == 1
    assert router.requests.count(packument_url("down")) == 2 * ATTEMPTS
    assert (info["missing"], info["failed"], info["still_failing"]) == (1, 3, 1)
    assert info["errors"]["broken"].startswith("malformed packument: ")
    assert (
        info["errors"]["down"] == f"GET {packument_url('down')} failed after 2 attempts: HTTP 503"
    )


def flaky(router: Router, url: str, times: int, *, delay: str | None = None) -> httpx.Client:
    """The router, except that the first `times` requests for `url` fail to connect, and
    responses for `delay` arrive late."""
    left = {"n": times}

    def handle(request: httpx.Request) -> httpx.Response:
        if str(request.url) == delay:
            time.sleep(0.02)
        if str(request.url) == url and left["n"] > 0:
            left["n"] -= 1
            router.requests.append(url)
            raise httpx.ConnectError("network is unreachable", request=request)
        return router.handler(request)

    return httpx.Client(transport=httpx.MockTransport(handle))


def test_dependency_network_failure_that_clears_is_evaluated(
    tmp_path: Path, router: Router
) -> None:
    url = serve_packument(router, "fresh-dep")
    candidates = [dependent("app", "fresh-dep"), dependent("other", "fresh-dep")]
    results, snapshot, info = run_dependencies(tmp_path, candidates, flaky(router, url, ATTEMPTS))
    assert router.requests.count(url) == ATTEMPTS + 1  # the retry pass got it
    for result in results:
        ((severity, _),) = dependency_findings(result)
        assert severity == "medium" and result.history[-1].forwarded
    assert f"GET {url} accept=application/json" in snapshot.entries
    assert (info["first_pass"], info["retry_passes"], info["still_failing"]) == (1, 1, 0)
    assert info["failed"] == info["versions_not_evaluated"] == 0 and info["errors"] == {}


def test_a_registry_outage_skips_dependency_retries(tmp_path: Path, router: Router) -> None:
    down = [f"down-{i:02}" for i in range(OUTAGE_MIN)]
    router.offline.update(packument_url(n) for n in down)
    serve_packument(router, "up-dep")
    candidates = [dependent("app", "up-dep", *down)]
    results, _, info = run_dependencies(tmp_path, candidates, router.client())
    assert info["retry_skipped"] == "outage" and info["retry_passes"] == 0
    assert (info["requests"], info["failed_requests"]) == (OUTAGE_MIN + 1, OUTAGE_MIN)
    assert info["still_failing"] == OUTAGE_MIN
    (result,) = results
    assert sum(s == "info" for s, _ in dependency_findings(result)) == OUTAGE_MIN


def test_dependency_lookup_cap_is_deterministic(tmp_path: Path, router: Router) -> None:
    for name in ("dep-a", "dep-b", "dep-c"):
        serve_packument(router, name)
    # Run order decides: dep-c (first seen) and dep-a are looked up, dep-b is over the cap.
    candidates = [dependent("app-1", "dep-c"), dependent("app-2", "dep-a", "dep-b")]
    (one, two), _, info = run_dependencies(tmp_path, candidates, router.client(), cap=2)
    assert packument_url("dep-b") not in router.requests
    assert [s for s, _ in dependency_findings(one)] == ["medium"]
    assert [s for s, _ in dependency_findings(two)] == ["medium", "info"]
    assert "1 added dependencies were not checked" in dependency_findings(two)[1][1]
    assert "`dep-b`" in dependency_findings(two)[1][1]
    assert (info["names"], info["capped"], info["looked_up"]) == (3, 1, 2)
    assert info["versions_not_evaluated"] == 1


def test_updates_are_planned_before_new_packages(tmp_path: Path, router: Router) -> None:
    for name in ("dep-new", "dep-upd"):
        serve_packument(router, name)
    candidates = [dependent("fresh", "dep-new"), dependent("app", "dep-upd", update=True)]
    (new, upd), _, info = run_dependencies(tmp_path, candidates, router.client(), cap=1)
    assert packument_url("dep-new") not in router.requests  # the update had the one lookup
    assert [s for s, _ in dependency_findings(upd)] == ["medium"]
    assert [s for s, _ in dependency_findings(new)] == ["info"]
    assert (info["names"], info["capped"]) == (2, 1)


def undeclared(candidate: Candidate, *names: str) -> Candidate:
    """`candidate` with Stage 3's `npm.undeclared-package` naming `names`."""
    finding = Finding(
        rule_id="npm.undeclared-package",
        rule_version=2,
        severity=Severity.INFO,
        weight=0.0,
        title="t",
        explanation="e",
        evidence=tuple(
            Evidence(kind=EvidenceKind.FILE_SPAN, path="a.js", snippet=f"[{n}] require('{n}')")
            for n in names
        ),
    )
    return candidate.model_copy(update={"findings": (finding,)})


def undeclared_findings(candidate: Candidate) -> list[str]:
    return [f.severity.value for f in candidate.findings if f.rule_id == "npm.undeclared.missing"]


def test_undeclared_names_are_planned_after_declared_ones(tmp_path: Path, router: Router) -> None:
    """A name the code loads without declaring it is looked up after every declared
    dependency, so it never takes one's place under the cap; a 404 reports."""
    serve_packument(router, "dep-a")
    candidates = [
        undeclared(dependent("wrapper", update=True), "payload-x"),
        dependent("app", "dep-a"),
    ]
    (wrapper, app), _, info = run_dependencies(
        tmp_path / "capped", candidates, router.client(), cap=1
    )
    assert packument_url("payload-x") not in router.requests
    assert [s for s, _ in dependency_findings(app)] == ["medium"]
    assert undeclared_findings(wrapper) == ["info"]  # over the cap: not evaluated
    stage4 = stage4_lookups(tmp_path / "capped")
    assert (info["names"], info["undeclared"], info["capped"]) == (1, 0, 0)  # Stage 1's
    assert (stage4["names"], stage4["undeclared"], stage4["capped"]) == (1, 1, 1)
    (wrapper, _), _, info = run_dependencies(tmp_path / "all", candidates, router.client())
    assert undeclared_findings(wrapper) == ["medium"] and wrapper.history[-1].forwarded
    stage4 = stage4_lookups(tmp_path / "all")
    assert (info["looked_up"], info["found"], stage4["looked_up"], stage4["missing"]) == (
        1,
        1,
        1,
        1,
    )


def test_one_release_cannot_use_up_the_lookup_cap(tmp_path: Path, router: Router) -> None:
    # A release earlier in the feed adds 2,000 dependencies that don't exist (404s count:
    # nothing tells them apart before asking). It claims `MAX_LOOKUPS_PER_RELEASE` of the cap;
    # a later release's fresh dependency is still checked.
    url = serve_packument(router, "easy-day-js")
    junk = [f"junk-{i:04}" for i in range(2_000)]
    candidates = [dependent("flood", *junk, update=True), dependent("victim", "easy-day-js")]
    (flood, victim), _, info = run_dependencies(tmp_path, candidates, router.client(), cap=100)
    assert router.requests.count(url) == 1
    assert len(router.requests) == MAX_LOOKUPS_PER_RELEASE + 1
    assert [s for s, _ in dependency_findings(victim)] == ["medium"]
    assert victim.history[-1].forwarded
    ((severity, text),) = dependency_findings(flood)  # one finding for 1,960 names, not 1,960
    assert severity == "info" and text.startswith(f"{NOT_EVALUATED}1960 added dependencies")
    assert "`junk-0040`" in text and "(+1950 more)" in text
    assert (info["names"], info["capped"], info["releases_limited"]) == (2_001, 1_960, 1)
    assert (info["looked_up"], info["missing"], info["found"]) == (41, 40, 1)
    assert info["versions_not_evaluated"] == 1


def test_names_another_release_claimed_are_checked_for_free(tmp_path: Path, router: Router) -> None:
    serve_packument(router, "shared-dep")
    junk = [f"junk-{i:03}" for i in range(MAX_LOOKUPS_PER_RELEASE)]
    # `big` lists shared-dep after its own 40 names, but `small` already claimed it.
    candidates = [dependent("small", "shared-dep"), dependent("big", *junk, "zz-shared-dep")]
    candidates[1] = dependent("big", *junk, "shared-dep")
    (_, big), _, info = run_dependencies(tmp_path, candidates, router.client())
    assert [s for s, _ in dependency_findings(big)] == ["medium"]  # nothing over the limit
    assert info["releases_limited"] == 0 and info["capped"] == 0


def test_the_lookup_cap_scales_with_the_window() -> None:
    start = datetime(2026, 10, 1, tzinfo=UTC)
    for hours, days in ((1, 1), (24, 1), (25, 2), (24 * 7, 7)):
        window = Window(start=start, end=start + timedelta(hours=hours))
        assert dependency_cap(window) == MAX_DEPENDENCY_LOOKUPS * days


def test_dependency_output_does_not_depend_on_thread_timing(tmp_path: Path, router: Router) -> None:
    # A name that is down for the run, one that fails once and clears on the retry, a slow one,
    # names over the per-release limit and a cap that binds: whichever thread asks first, every
    # run writes the same files.
    names = ["clears", "down", "slow", *(f"n-{i:02}" for i in range(MAX_LOOKUPS_PER_RELEASE))]
    for name in names:
        serve_packument(router, name)
    router.offline.add(packument_url("down"))
    candidates = [
        dependent("big", *names[3:], "slow", update=True),
        *(dependent(f"app-{i}", "clears", "down", "slow") for i in range(6)),
        dependent("last", "n-00", "unknown"),
    ]
    outputs, infos = set(), set()
    for i in range(20):
        directory = tmp_path / str(i)
        client = flaky(router, packument_url("clears"), ATTEMPTS, delay=packument_url("slow"))
        _, _, info = run_dependencies(
            directory, candidates, client, cap=MAX_LOOKUPS_PER_RELEASE + 2, workers=(1, 8)[i % 2]
        )
        assert info["still_failing"] == 1 and info["capped"] == 2
        outputs.add((directory / "run" / "correlate.jsonl").read_bytes())
        infos.add(untimed((directory / "run" / CORRELATE_INFO).read_bytes()))
        infos.add((directory / "run" / TRIAGE_INFO).read_bytes())
    assert len(outputs) == 1 and len(infos) == 2  # one `correlate.json`, one `triage.json`


def untimed(correlate_info: bytes) -> bytes:
    """`correlate.json` without its funnel's running times (decision 0030: they differ between
    re-runs; Stage 4's own crossed a 0.1 s rounding step on a loaded machine)."""
    info = json.loads(correlate_info)
    info["funnel"].pop("timings")
    return json.dumps(info, sort_keys=True).encode()


def test_run_watchlist_is_the_recorded_one(tmp_path: Path) -> None:
    data = DataDir(tmp_path / "data")
    watchlist = Watchlist(
        ecosystem="npm",
        source="t",
        built_at=datetime(2026, 10, 1, tzinfo=UTC),
        min_monthly_downloads=1,
        entries={"react": WatchEntry(monthly_downloads=10)},
    )
    _, sha = data.watchlists.save("npm", watchlist.id, watchlist)
    manifest = RunManifest(
        run_id="r",
        tool_version="t",
        ecosystem="npm",
        as_of=DEP_AS_OF,
        window=Window(start=DEP_AS_OF - timedelta(hours=1), end=DEP_AS_OF),
        cursor_since=0,
        cursor_until=1,
        snapshot_sha256="0",
        changes_sha256="0",
        change_count=0,
        skipped_count=0,
        packages_seen=0,
    )
    assert run_watchlist(data, manifest) is None
    recorded = manifest.model_copy(update={"watchlist_id": watchlist.id, "watchlist_sha256": sha})
    loaded = run_watchlist(data, recorded)
    assert loaded is not None and "react" in loaded.entries
    with pytest.raises(ValueError, match="changed since it was recorded"):
        run_watchlist(data, recorded.model_copy(update={"watchlist_sha256": "f" * 64}))


def test_versions_of_one_package_share_its_lookup_allowance(tmp_path: Path, router: Router) -> None:
    # 25 versions of one throwaway package, each adding 40 names that don't exist, would use up
    # an hourly run's cap if the allowance were per version. It is per package.
    url = serve_packument(router, "easy-day-js")
    flood = []
    for v in range(25):
        base = dependent("flood", *(f"junk-{v:02}-{i:02}" for i in range(40)), update=True)
        ref = base.change.new.ref.model_copy(update={"version": f"1.0.{v + 1}"})
        new = base.change.new.model_copy(update={"ref": ref})
        flood.append(
            base.model_copy(update={"change": base.change.model_copy(update={"new": new})})
        )
    candidates = [*flood, dependent("victim", "easy-day-js")]
    *_, victim = run_dependencies(tmp_path, candidates, router.client(), cap=1_000)[0]
    assert router.requests.count(url) == 1
    assert len(router.requests) == MAX_LOOKUPS_PER_RELEASE + 1  # flood's 40, then the victim's
    assert [s for s, _ in dependency_findings(victim)] == ["medium"]


def test_a_deeply_nested_packument_is_malformed_not_a_crash(tmp_path: Path, router: Router) -> None:
    router.add_bytes(packument_url("deep"), b"[" * 200_000)
    (result,), _, info = run_dependencies(tmp_path, [dependent("app", "deep")], router.client())
    ((severity, text),) = dependency_findings(result)
    assert severity == "info" and text.startswith(NOT_EVALUATED)  # one fixed text, details below
    assert info["failed"] == 1 and "nested too deeply" in json.dumps(info["errors"])


# --- The move itself: same findings, now from Stage 1 -------------------------------------


def label(name: str) -> tuple[MalwareLabel, ...]:
    return (
        MalwareLabel(
            id=f"MAL-{name}",
            published=DEP_AS_OF - timedelta(days=2),
            ranges=(AffectedRange(introduced="0"),),
        ),
    )


LABELS = LabelSet(
    ecosystem="npm",
    source="t",
    fetched_at=DEP_AS_OF - timedelta(days=1),
    source_sha256="0" * 64,
    labels={"evil-dep": label("evil-dep"), "kx-evil": label("kx-evil")},
)
WATCHLIST = Watchlist(
    ecosystem="npm",
    source="t",
    built_at=DEP_AS_OF - timedelta(days=1),
    min_monthly_downloads=1,
    entries={"dayjs": WatchEntry(monthly_downloads=80_000_000)},
)


def stage1_finding(rule_id: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        rule_version=1,
        severity=Severity.LOW,
        weight=1.0,
        title="t",
        explanation=f"{rule_id}.",
    )


def every_intel_rule(router: Router) -> list[Candidate]:
    """Versions on which each intel rule fires (and one Stage 4 rule, on a name a Stage 1
    rule asked for too), with the registry answers they need."""
    serve_packument(router, "fresh-dep")
    serve_packument(router, "easy-day-js", hours_old=24 * 400)
    githead = dependent("gh", update=True)
    assert githead.change.previous is not None
    previous = githead.change.previous.model_copy(
        update={"publish": githead.change.previous.publish.model_copy(update={"git_head": "a1"})}
    )
    githead = githead.model_copy(
        update={"change": githead.change.model_copy(update={"previous": previous})}
    )
    revived = dependent("rv", "fresh-dep", update=True).model_copy(
        update={
            "findings": (
                stage1_finding("npm.dormant-revived"),
                stage1_finding("npm.dependency.added"),
            )
        }
    )
    return [
        githead,
        dependent("km", "evil-dep"),
        dependent("kx-evil"),
        revived,
        dependent("ff", "fresh-dep"),
        dependent("ms", "missing-dep"),
        dependent("ne", "easy-day-js"),
        undeclared(dependent("wrapper", update=True), "missing-dep"),
    ]


# Stage 4's rule list before decision 0029: the intel rules in their old places (the npm
# correlation rules, with `npm.undeclared.missing` between `missing` and `name-embeds-popular`).
# `npm.known-malware.previous` (decision 0049), after them, was never Stage 4's.
MOVED = INTEL_RULES[:7]
MOVED_IDS = frozenset(r.id for r in MOVED)
OLD_STAGE4: tuple[CorrelationRule, ...] = (
    *INTEL_RULES[:6],
    CORRELATION_RULES[0],
    INTEL_RULES[6],
    *CORRELATION_RULES[1:],
)


def test_old_stage4_is_the_moved_rules_in_their_old_order() -> None:
    assert CORRELATION_RULES[0].id == "npm.undeclared.missing"
    assert [r.id for r in OLD_STAGE4[:8]] == [
        "npm.provenance.githead-dropped",
        "npm.dependency.known-malware",
        "npm.known-malware.self",
        "npm.combination.revived-with-new-dependency",
        "npm.dependency.fresh-foreign",
        "npm.dependency.missing",
        "npm.undeclared.missing",
        "npm.dependency.name-embeds-popular",
    ]
    assert {r.id for r in INTEL_RULES} == INTEL_RULE_IDS
    assert {"npm.known-malware.previous"} == INTEL_RULE_IDS - MOVED_IDS and len(INTEL_RULES) == 8


def test_stage4_no_longer_runs_the_intel_rules() -> None:
    assert not INTEL_RULE_IDS & {r.id for r in CORRELATION_RULES}


def test_each_moved_rule_gives_identical_findings_in_stage_1(
    tmp_path: Path, router: Router
) -> None:
    """Stage 1's intel then Stage 4 give every version the findings and decision that Stage 4
    alone gave with the old rule list, the intel findings now coming first (Stage 1's)."""
    candidates = every_intel_rule(router)
    new = run_stages_1_and_4(
        tmp_path / "new", candidates, router.client(), known_bad=LABELS, watchlist=WATCHLIST
    ).results
    old_dir = tmp_path / "old" / "run"
    old_dir.mkdir(parents=True)
    write_jsonl(old_dir / "triage.jsonl", candidates)
    (old_dir / "ast.jsonl").write_bytes(b"")
    fetcher = fetcher_for(tmp_path / "old", router.client())
    ctx = CorrelationContext(
        as_of=DEP_AS_OF,
        known_bad=LABELS,
        watchlist=WATCHLIST,
        dependencies=NpmDependencyLookup(fetcher),
    )
    old = tuple(correlate_run(old_dir, ctx, OLD_STAGE4, repo=repo_lookup(fetcher)))
    fetcher.close()
    fired: set[str] = set()
    for before, after in zip(old, new, strict=True):
        moved = [f for f in before.findings if f.rule_id in INTEL_RULE_IDS]
        assert [f for f in after.findings if f.rule_id in INTEL_RULE_IDS] == moved
        assert sorted(after.findings, key=repr) == sorted(before.findings, key=repr)
        # `would_compare` reads the findings Stage 4 starts with (decision 0030): the intel's
        # are among them now, so enforce mode would compare more of these versions.
        assert [d.model_copy(update={"would_compare": None}) for d in after.history] == [
            d.model_copy(update={"would_compare": None}) for d in before.history
        ]
        fired.update(f.rule_id for f in moved)
    assert fired == MOVED_IDS  # every moved rule was compared on a version it fires on
    assert any(f.rule_id == "npm.undeclared.missing" for f in new[-1].findings)


def test_a_name_both_stages_need_is_asked_once(tmp_path: Path, router: Router) -> None:
    """A package one version declares and another loads without declaring is looked up by
    Stage 1; Stage 4 answers `npm.undeclared.missing` from Stage 1's recorded 404 (adopted into
    its own snapshot, so a replay reads it) instead of asking again."""
    candidates = [
        dependent("app", "shared-dep"),
        undeclared(dependent("wrapper", update=True), "shared-dep"),
    ]
    ran = run_stages_1_and_4(tmp_path, candidates, router.client())
    assert router.requests.count(packument_url("shared-dep")) == 1
    app, wrapper = ran.results
    assert any(f.rule_id == "npm.dependency.missing" for f in app.findings)
    assert undeclared_findings(wrapper) == ["medium"] and wrapper.history[-1].forwarded
    key = packument_key("shared-dep")
    assert ran.stage4_snapshot.entries[key] == ran.snapshot.entries[key]
    stage4 = stage4_lookups(tmp_path)
    assert (stage4["names"], stage4["looked_up"], stage4["missing"]) == (1, 1, 1)
    assert stage4["requests"] == 0  # nothing went to the network in Stage 4


def test_intel_adds_findings_and_keeps_stage1_decisions(tmp_path: Path, router: Router) -> None:
    """Stage 1's routing is the metadata rules' alone in this step: an intel finding at
    MEDIUM doesn't change `forwarded` or `flagged` (the funnel's gate 1 will)."""
    from kitsunox.core.models import StageDecision

    serve_packument(router, "fresh-dep")
    decision = StageDecision(stage="triage", forwarded=False, reason="no signal", flagged=False)
    candidate = dependent("app", "fresh-dep").model_copy(update={"history": (decision,)})
    fetcher = fetcher_for(tmp_path, router.client())
    ctx = CorrelationContext(
        as_of=DEP_AS_OF, dependencies=NpmDependencyLookup(fetcher, names="declared")
    )
    (out,), info = intel([candidate], ctx, INTEL_RULES)
    fetcher.close()
    assert [f.rule_id for f in out.findings] == ["npm.dependency.fresh-foreign"]
    assert out.history == (decision,)
    assert set(info) == {
        "as_of", "known_bad", "watchlist", "rules", "known_previous", "dependency_lookups"
    }  # fmt: skip
    assert info["known_bad"] is None and info["watchlist"] is None


def test_intel_without_lookups_records_no_lookup_counts() -> None:
    out, info = intel([dependent("app", "dep")], CorrelationContext(as_of=DEP_AS_OF), INTEL_RULES)
    assert "dependency_lookups" not in info
    assert not out[0].findings  # no lookup: the dependency rules say nothing


def test_stage_1_plans_only_declared_names(tmp_path: Path) -> None:
    candidates = [undeclared(dependent("wrapper", "dep-a", update=True), "loaded-x")]
    fetcher = fetcher_for(tmp_path, offline())
    ctx = CorrelationContext(as_of=DEP_AS_OF)
    declared = NpmDependencyLookup(fetcher, names="declared")
    assert declared.plan(candidates, ctx) == ("dep-a",)
    assert declared.stats()["undeclared"] == 0
    loaded = NpmDependencyLookup(fetcher, names="undeclared")
    assert loaded.plan(candidates, ctx) == ("loaded-x",)
    assert NpmDependencyLookup(fetcher).plan(candidates, ctx) == ("dep-a", "loaded-x")
    fetcher.close()


def test_registry_records_keep_only_packument_requests() -> None:
    def entry(url: str) -> SnapshotEntry:
        return SnapshotEntry(
            url=url,
            status=200,
            content_type=None,
            sha256="0" * 64,
            size=1,
            fetched_at=DEP_AS_OF,
        )

    tarball = "https://registry.npmjs.org/kx/-/kx-1.0.0.tgz"
    archive = "https://codeload.github.com/o/r/tar.gz/" + "a" * 40
    snapshot = Snapshot(
        entries={
            packument_key("@s/dep"): entry(packument_url("@s/dep")),
            f"GET {tarball}": entry(tarball),
            f"GET {archive}": entry(archive),
        }
    )
    assert list(registry_records(snapshot).entries) == [packument_key("@s/dep")]


@pytest.mark.parametrize("names", ["declared", "undeclared", "all"])
def test_without_a_plan_names_are_asked_when_needed(
    tmp_path: Path, router: Router, names: Any
) -> None:
    serve_packument(router, "dep")
    fetcher = fetcher_for(tmp_path, router.client())
    lookup = NpmDependencyLookup(fetcher, cap=None, per_release=None, names=names)
    assert lookup("dep").status.value == "found"
    fetcher.close()
