"""Gate 1's known routes (step 4 M1, decision 0042): updates of packages OSV, our reports or
their account already speak against are read. Each fixture is the shape of a live miss of
2026-12-17..27 (`notes/step4/live-misses-2026-12-27.md`), with inert names and data."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from kitsunox.core.models import (
    ArtifactRef,
    Candidate,
    Change,
    PackageVersionRef,
    Popularity,
    PublishInfo,
    StageDecision,
    VersionSnapshot,
    Window,
)
from kitsunox.core.rules import RuleContext
from kitsunox.core.run import RunManifest
from kitsunox.evaluation.labels import AffectedRange, LabelSet, MalwareLabel
from kitsunox.evaluation.ledger import stage1_route
from kitsunox.stages import funnel
from kitsunox.stages.funnel import CODES, KNOWN_ROUTES, gate1, route_code
from kitsunox.stages.known import (
    KNOWN_DAYS,
    KnownRoutes,
    ReportedPackage,
    reported_packages,
)
from kitsunox.stages.links import LinkStore, ReleaseKeys, open_read_only, publisher_packages
from kitsunox.stages.triage import code_route, triage

AS_OF = datetime(2026, 12, 19, tzinfo=UTC)
BIG = 200 * 1024  # over `SMALL_UPDATE_BYTES`, the same size in both releases: no other route
EVERY = (AffectedRange(introduced="0"),)


def snap(
    name: str,
    version: str,
    published: datetime,
    *,
    publisher: str | None = "someone",
    trusted: str | None = None,
) -> VersionSnapshot:
    return VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name=name, version=version),
        publish=PublishInfo(published_at=published, publisher=publisher, trusted_publisher=trusted),
        manifest={"name": name, "version": version},
        artifact=ArtifactRef(url=f"https://r.test/{name}-{version}.tgz", unpacked_size=BIG),
    )


def update(name: str, *, version: str = "1.4.1", **kwargs: str | None) -> Change:
    """An update an hour before `AS_OF`, its previous release a year older: not young."""
    return Change(
        new=snap(name, version, AS_OF - timedelta(hours=1), **kwargs),
        previous=snap(name, "1.0.0", AS_OF - timedelta(days=365)),
        popularity=Popularity(source="t", downloads=None, period_days=30, watched=False),
    )


def label(
    id_: str,
    published: datetime,
    *,
    versions: tuple[str, ...] = (),
    ranges: tuple[AffectedRange, ...] = EVERY,
) -> MalwareLabel:
    return MalwareLabel(id=id_, published=published, versions=versions, ranges=ranges)


def labels(entries: dict[str, tuple[MalwareLabel, ...]]) -> LabelSet:
    return LabelSet(
        ecosystem="npm", source="t", fetched_at=AS_OF, source_sha256="0" * 64, labels=entries
    )


MAY = datetime(2026, 5, 2, tzinfo=UTC)
AUGUST = datetime(2026, 8, 20, tzinfo=UTC)
LABELS = labels(
    {
        # an all-versions record from May, far past `PROJECTION_DAYS` (`ionic-insta-api-wrapper`)
        "insta-wrapper": (label("MAL-2026-1", MAY),),
        # a record naming one earlier version only (`@divineubg/divine`)
        "@div/divine": (label("MAL-2026-2", AUGUST, versions=("1.0.5",), ranges=()),),
        # an attacker's own scoped package (`@zervonex/baileys`)
        "@zervo/baileys": (label("MAL-2026-3", AUGUST),),
        # an attacker's other package (`@kazehayadev1/raidenx-baileys`)
        "@kaze/other-bot": (label("MAL-2026-4", AUGUST),),
        # a real package compromised once: some versions named
        "real-lib": (label("MAL-2026-5", AUGUST, versions=("2.0.1",), ranges=()),),
        # published after the run
        "later": (label("MAL-2026-6", AS_OF + timedelta(days=1)),),
    }
)


def known(**kwargs: object) -> KnownRoutes:
    return KnownRoutes(AS_OF, labels=LABELS, **kwargs)  # type: ignore[arg-type]


# Route 1: labelled package --------------------------------------------------------------


def test_an_update_of_a_labelled_package_is_read_whatever_its_record_names() -> None:
    routes = known()
    assert routes(update("insta-wrapper")) == "labelled package: MAL-2026-1"
    # The record names only 1.0.5; 1.1.3 is read all the same.
    assert routes(update("@div/divine", version="1.1.3")) == "labelled package: MAL-2026-2"
    assert routes(update("real-lib", version="2.0.4")) == "labelled package: MAL-2026-5"
    assert routes.stats()["routed"] == {
        "labelled": 3,
        "labelled-name": 0,
        "labelled-account": 0,
        "reported": 0,
    }


def test_a_record_published_after_the_run_or_another_package_routes_nothing() -> None:
    routes = known()
    assert routes(update("later")) is None
    assert routes(update("insta-wrapper-two")) is None
    assert KnownRoutes(AS_OF)(update("insta-wrapper")) is None  # no label set


def test_new_packages_and_registry_placeholders_are_not_this_routes() -> None:
    routes = known()
    new = Change(new=snap("insta-wrapper", "1.0.0", AS_OF))
    assert routes(new) is None
    assert code_route(new, known=routes) == "new package"
    placeholder = update("insta-wrapper", version="0.0.1-security", publisher="npm")
    assert routes(placeholder) is None


def test_the_route_comes_after_every_other_route() -> None:
    small = update("insta-wrapper").model_copy(
        update={"new": snap("insta-wrapper", "1.4.1", AS_OF).model_copy(update={"artifact": None})}
    )
    assert code_route(small, known=known()) == "unpacked size unknown"
    assert code_route(update("insta-wrapper")) is None  # off without the lookup
    assert code_route(update("insta-wrapper"), known=known()) == "labelled package: MAL-2026-1"


def test_known_malware_self_past_its_projection_window_is_still_read() -> None:
    """`npm.known-malware.self` is INFO for a release more than 90 days after an all-versions
    record; the labelled route reads the release anyway, and gate 1 passes it."""
    candidate = triage(update("insta-wrapper"), RuleContext(as_of=AS_OF), known=known())
    decision = candidate.history[-1]
    assert decision.forwarded and decision.reason == "labelled package: MAL-2026-1"
    gate = gate1(candidate)
    assert gate.passed and gate.encode() == "g1:pass:labelled"


# Route 2: near a labelled name ----------------------------------------------------------


def test_a_scope_kin_to_a_labelled_scope_with_the_same_name_is_read() -> None:
    routes = known()
    assert routes(update("@zervox/baileys")) == "near a labelled name: @zervo/baileys (MAL-2026-3)"
    assert routes(update("@zervodev/Baileys")) == (
        "near a labelled name: @zervo/baileys (MAL-2026-3)"
    )


def test_other_names_are_not_near() -> None:
    routes = known()
    assert routes(update("@zervo-x/other")) is None  # another base name
    assert routes(update("@whiskeysockets/baileys")) is None  # scopes not kin
    assert routes(update("zervox-baileys")) is None  # unscoped
    # Kin of a package compromised once (no all-versions record) is not an attacker's.
    partial = labels(
        {"@realorg/lib": (label("MAL-2026-7", AUGUST, versions=("1.0.1",), ranges=()),)}
    )
    assert KnownRoutes(AS_OF, labels=partial)(update("@realorgx/lib")) is None


# Route 3: labelled account --------------------------------------------------------------


class PublishedBy:
    """An `AccountPackages` over a table, recording what it was asked."""

    def __init__(self, table: dict[str, frozenset[str]]) -> None:
        self.table = table
        self.asked: list[str] = []

    def __call__(self, account: str) -> frozenset[str]:
        self.asked.append(account)
        return self.table.get(account, frozenset())


def test_an_update_by_the_publisher_of_a_labelled_package_is_read() -> None:
    """`kurosaki-baileys`: its publisher had published `@kazehayadev1/raidenx-baileys`."""
    lookup = PublishedBy({"kaze": frozenset({"kurosaki-bot", "@kaze/other-bot"})})
    routes = known(accounts=lookup)
    change = update("kurosaki-bot", publisher="Kaze")
    assert routes(change) == "labelled account: kaze published @kaze/other-bot (MAL-2026-4)"
    routes(update("kurosaki-bot", version="1.2.0", publisher="kaze"))
    assert lookup.asked == ["kaze"]  # once per account
    assert routes.stats()["account_lookups"] == 1


def test_trusted_publishing_npm_and_unlabelled_or_partly_labelled_packages_route_nothing() -> None:
    lookup = PublishedBy(
        {
            "kaze": frozenset({"@kaze/other-bot"}),
            "maintainer": frozenset({"real-lib", "tool"}),
            "npm": frozenset({"@kaze/other-bot"}),
        }
    )
    routes = known(accounts=lookup)
    assert routes(update("tool", publisher="kaze", trusted="github")) is None
    assert routes(update("tool", publisher="npm")) is None
    assert routes(update("tool", publisher=None)) is None
    assert routes(update("tool", publisher="maintainer")) is None  # real-lib: compromised once
    assert routes(update("tool", publisher="stranger")) is None
    assert known()(update("tool", publisher="kaze")) is None  # no store: route off


def test_a_store_that_fails_routes_nothing_and_is_counted() -> None:
    def broken(account: str) -> frozenset[str]:
        raise sqlite3.OperationalError("disk I/O error")

    routes = known(accounts=broken)
    assert routes(update("tool", publisher="kaze")) is None
    assert routes.stats()["account_errors"] == {"OperationalError": 1}


def test_a_condition_is_the_routes_reason_without_counting_a_route() -> None:
    """What the wide read asks for a version another route took (decision 0043 addendum)."""
    routes = known()
    change = update("insta-wrapper")
    reason = routes.condition(change)
    assert reason is not None and reason.startswith("labelled package: ")
    assert routes.condition(update("quiet-lib", publisher=None)) is None
    assert sum(routes.routed.values()) == 0
    assert routes(change) == reason and routes.routed["labelled"] == 1


def test_the_link_store_answers_an_accounts_packages_by_publish_time(tmp_path: Path) -> None:
    path = tmp_path / "links.sqlite"
    with LinkStore(path) as store:
        store.add_releases(
            [
                ReleaseKeys(
                    package=name,
                    version="1.0.0",
                    published_at=at,
                    seen_at=at,
                    run_id="r",
                    new_like=True,
                    accounts=(("publisher", "kaze"), ("email", "k@x.test")),
                )
                for name, at in (
                    ("@kaze/other-bot", AS_OF - timedelta(days=3)),
                    ("kaze-later", AS_OF + timedelta(days=1)),
                )
            ]
        )
        assert store.publisher_packages("Kaze", AS_OF) == {"@kaze/other-bot"}
        assert store.publisher_packages("k@x.test", AS_OF) == frozenset()  # publisher keys only
    db = open_read_only(path)
    assert publisher_packages(db, "kaze", AS_OF + timedelta(days=2)) == {
        "@kaze/other-bot",
        "kaze-later",
    }
    with pytest.raises(sqlite3.Error):
        db.execute("INSERT INTO seed VALUES ('a', '1', 'v', 'x', NULL, '')")


# Route 4: reported package --------------------------------------------------------------


def test_an_update_of_a_package_reported_recently_is_read() -> None:
    seen = ReportedPackage(version="0.0.17", run_id="R1", as_of=AS_OF - timedelta(days=2))
    routes = known(reported={"bot": seen})
    assert routes(update("bot")) == "reported package: 0.0.17 in run R1"
    assert routes(update("bot-two")) is None
    # The stronger reason wins for a labelled package.
    both = known(reported={"insta-wrapper": seen})
    assert both(update("insta-wrapper")) == "labelled package: MAL-2026-1"


def manifest(run_id: str, as_of: datetime) -> RunManifest:
    return RunManifest(
        run_id=run_id,
        tool_version="t",
        ecosystem="npm",
        as_of=as_of,
        window=Window(start=as_of - timedelta(hours=1), end=as_of),
        cursor_since=0,
        cursor_until=1,
        snapshot_sha256="0" * 64,
        changes_sha256="0" * 64,
        change_count=0,
        skipped_count=0,
        packages_seen=0,
    )


def write_run(runs: Path, run_id: str, as_of: datetime, entries: list[object]) -> None:
    run = runs / run_id
    (run / "report").mkdir(parents=True)
    (run / "manifest.json").write_text(manifest(run_id, as_of).model_dump_json())
    (run / "report" / "report.json").write_text(json.dumps({"entries": entries}))


def test_reported_packages_reads_the_reports_of_the_runs_before(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    day = timedelta(days=1)
    entry = {"name": "bot", "version": "1.0.0", "rank": 1}
    write_run(runs, "A-old", AS_OF - (KNOWN_DAYS + 1) * day, [entry])
    write_run(runs, "B-edge", AS_OF - KNOWN_DAYS * day, [{**entry, "name": "edge"}])
    write_run(runs, "C", AS_OF - 2 * day, [entry, {"name": "x"}, "junk"])
    write_run(runs, "D", AS_OF - day, [{**entry, "version": "1.0.1"}])
    write_run(runs, "E-self", AS_OF, [{**entry, "name": "mine"}])
    write_run(runs, "F-later", AS_OF + day, [{**entry, "name": "later"}])
    (runs / "G-broken").mkdir()
    (runs / "G-broken" / "manifest.json").write_text("{")
    own = manifest("E-self", AS_OF)
    found = reported_packages(runs, "E-self", own)
    assert set(found) == {"bot", "edge"}
    assert found["bot"] == ReportedPackage(version="1.0.1", run_id="D", as_of=AS_OF - day)
    assert reported_packages(tmp_path / "none", "E-self", own) == {}


# Gate 1 and the ledger ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("reason", "code"),
    [
        ("labelled package: MAL-2026-1", "labelled"),
        ("near a labelled name: @a/b (MAL-1)", "labelled-name"),
        ("labelled account: a published b (MAL-1)", "labelled-account"),
        ("reported package: 1.0.0 in run R", "reported"),
    ],
)
def test_each_route_is_a_gate1_pass_code_and_a_ledger_route(reason: str, code: str) -> None:
    assert route_code(reason) == code
    assert code in CODES[("g1", "pass")]
    assert stage1_route(reason) == code
    decision = StageDecision(stage="triage", forwarded=True, reason=reason)
    gate = gate1(Candidate(change=update("x"), history=(decision,)))
    assert gate.encode() == f"g1:pass:{code}"


def test_the_codes_are_in_order_and_the_gates_version_moved() -> None:
    passes = list(CODES[("g1", "pass")])
    assert passes[passes.index("young") + 1 : passes.index("intel-incomplete")] == list(
        KNOWN_ROUTES.values()
    )
    assert route_code("labelled packages") is None  # the reason's own text, then ": "
    assert funnel.GATES_VERSION >= 13
