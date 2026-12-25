"""Dependency-reputation rules (Stage 1's intel since decision 0029; `npm.undeclared.missing`
Stage 4's): `npm.dependency.fresh-foreign`,
`npm.dependency.missing` and `npm.dependency.name-embeds-popular`, on hand-made packuments."""

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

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
)
from kitsunox.core.watchlist import WatchEntry, Watchlist
from kitsunox.ecosystems.npm.packument import Packument
from kitsunox.ecosystems.npm.rules.correlate import (
    AddedDependency,
    FreshForeignDependency,
    MissingDependency,
    NameEmbedsPopular,
    UndeclaredMissing,
    bundled_dependencies,
    embedded_popular_name,
    foreign_added_dependencies,
    malformed_alias,
    sibling_reason,
    undeclared_lookups,
)
from kitsunox.reporting.report import stage_of
from kitsunox.stages.correlate import (
    DECLARED_ONLY,
    FOLLOW_ON_ALONE,
    NOT_EVALUATED,
    CorrelationContext,
    DependencyRecord,
    DependencyStatus,
    decide,
    score,
)
from kitsunox.stages.intel import dependency_record
from kitsunox.stages.repo import NetworkRequests

PUBLISHED = datetime(2026, 6, 17, 1, 17, tzinfo=UTC)  # the dependent's publish time
AS_OF = PUBLISHED + timedelta(hours=1)

WATCHLIST = Watchlist(
    ecosystem="npm",
    source="t",
    built_at=datetime(2026, 6, 1, tzinfo=UTC),
    min_monthly_downloads=43_000,
    entries={
        "dayjs": WatchEntry(monthly_downloads=80_000_000),
        "crypto-js": WatchEntry(monthly_downloads=40_000_000),
        "react": WatchEntry(monthly_downloads=200_000_000),
        "left-pad": WatchEntry(monthly_downloads=500_000),  # watched, but below the bar
        "@babel/core": WatchEntry(monthly_downloads=100_000_000),  # scoped: never a target
        "vue": WatchEntry(monthly_downloads=30_000_000),  # too short to embed
        "tailwindcss": WatchEntry(monthly_downloads=60_000_000),
        "postcss": WatchEntry(monthly_downloads=300_000_000),
    },
)


def iso(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


def packument(
    name: str,
    first: datetime,
    *,
    maintainers: Sequence[str] = ("stranger",),
    publisher: str | None = "stranger",
    removed: Sequence[str] = (),
    later: datetime | None = None,
) -> DependencyRecord:
    """A packument for `name` with version 1.0.0 published at `first` (and 1.0.1 at `later`),
    run through the real parser. Versions in `removed` keep only their `time` entry, as after a
    takedown."""
    people = [{"name": m} for m in maintainers]
    user = {"name": publisher} if publisher else None
    times = {"1.0.0": first} | ({"1.0.1": later} if later else {})
    doc: dict[str, Any] = {
        "name": name,
        "maintainers": people,
        "time": {"created": iso(first), "modified": iso(first)}
        | {v: iso(t) for v, t in times.items()},
        "versions": {
            v: {"name": name, "version": v, "maintainers": people, "_npmUser": user}
            for v in times
            if v not in removed
        },
    }
    return dependency_record(Packument(doc, expected_name=name))


class Lookup:
    def __init__(self, records: Mapping[str, DependencyRecord]) -> None:
        self.records = records
        self.asked: list[str] = []

    def plan(self, candidates: Sequence[Candidate], ctx: CorrelationContext) -> Sequence[str]:
        return ()

    def new_pass(self) -> None:
        pass

    def requests(self) -> NetworkRequests:
        return NetworkRequests()

    def __call__(self, name: str) -> DependencyRecord:
        self.asked.append(name)
        return self.records.get(name, DependencyRecord(name=name, status=DependencyStatus.MISSING))

    def stats(self) -> Mapping[str, object]:
        return {}


def snap(name: str, version: str, deps: Mapping[str, str], **publish: Any) -> VersionSnapshot:
    return VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name=name, version=version),
        publish=PublishInfo(**publish),
        manifest={"dependencies": dict(deps)},
    )


def update(
    deps: Mapping[str, str],
    *,
    name: str = "@mastra/node-audio",
    before: Mapping[str, str] | None = None,
    maintainers: tuple[str, ...] = ("ehindero",),
) -> Candidate:
    new = snap(
        name,
        "0.1.8",
        deps,
        published_at=PUBLISHED,
        publisher=maintainers[0] if maintainers else None,
        maintainers=maintainers,
    )
    old = snap(name, "0.1.7", before or {}, publisher=maintainers[0] if maintainers else None)
    return Candidate(change=Change(new=new, previous=old))


def ctx(**records: DependencyRecord) -> CorrelationContext:
    return CorrelationContext(as_of=AS_OF, watchlist=WATCHLIST, dependencies=Lookup(records))


FRESH = PUBLISHED - timedelta(hours=18)
OLD = PUBLISHED - timedelta(days=200)


def fresh_foreign(candidate: Candidate, context: CorrelationContext) -> list[Any]:
    return list(FreshForeignDependency().evaluate_candidate(candidate, context))


def test_fresh_dependency_from_strangers_fires() -> None:
    record = packument("easy-day-js", FRESH, maintainers=("sergey2016",), publisher="sergey2016")
    (found,) = fresh_foreign(update({"easy-day-js": "^1.11.21"}), ctx(**{"easy-day-js": record}))
    assert found.severity is Severity.MEDIUM and found.weight == 3.0
    assert "first published 18.0 hours before this release" in found.explanation
    assert "(sergey2016; this package: ehindero)" in found.explanation
    assert found.evidence[0].path == "package.json:dependencies.easy-day-js"
    assert found.evidence[1].after == "sergey2016"
    assert found.evidence[1].snippet == "1.0.0 published 2026-06-16T07:17:00+00:00"
    assert score([found]) == 3.0


@pytest.mark.parametrize("version", ["0.2.2-alpha.2", "0.1.1-rc.27", "0.0.41-canary-883008ec9"])
def test_a_prerelease_is_low(version: str) -> None:
    """v3 (round 3, X7): npm installs a prerelease only when asked for it."""
    candidate = update({"easy-day-js": "^1.11.21"})
    new = candidate.change.new
    ref = new.ref.model_copy(update={"version": version})
    candidate = candidate.model_copy(
        update={
            "change": candidate.change.model_copy(
                update={"new": new.model_copy(update={"ref": ref})}
            )
        }
    )
    record = packument("easy-day-js", FRESH, maintainers=("sergey2016",), publisher="sergey2016")
    (found,) = fresh_foreign(candidate, ctx(**{"easy-day-js": record}))
    assert (found.severity, found.weight) == (Severity.LOW, 1.0)
    assert found.explanation.endswith("only when asked for it by version or tag.")
    assert not decide([found]).forwarded
    # A lookup that failed is still "not evaluated" (INFO), prerelease or not.
    failed = DependencyRecord(name="easy-day-js", status=DependencyStatus.FAILED)
    (info,) = fresh_foreign(candidate, ctx(**{"easy-day-js": failed}))
    assert info.severity is Severity.INFO


def test_a_fresh_package_in_a_watched_scope_is_low() -> None:
    """v4 (round 4, F1): `@babel/core` is watched, so `@babel/new` comes from the scope's
    owner, an established publisher (`@earendil-works/pi-schema` beside `pi-ai`). Another
    scope, or none, stays MEDIUM; a prerelease gets both notes."""

    def one(target: str, version: str = "0.1.8") -> Finding:
        candidate = update({target: "^1"})
        new = candidate.change.new
        ref = new.ref.model_copy(update={"version": version})
        candidate = candidate.model_copy(
            update={
                "change": candidate.change.model_copy(
                    update={"new": new.model_copy(update={"ref": ref})}
                )
            }
        )
        (found,) = fresh_foreign(candidate, ctx(**{target: packument(target, FRESH)}))
        assert isinstance(found, Finding)
        return found

    sibling = one("@babel/new")
    assert (sibling.severity, sibling.weight) == (Severity.LOW, 1.0)
    assert sibling.explanation.endswith(
        "Its scope `@babel` also holds `@babel/core`, a package on the run's watchlist: only "
        "the scope's owner can publish there."
    )
    assert one("@babel2/new").severity is Severity.MEDIUM
    assert one("babel-new").severity is Severity.MEDIUM
    both = one("@babel/new", "1.0.0-rc.1")
    assert both.severity is Severity.LOW
    assert "only when asked for it" in both.explanation and "`@babel/core`" in both.explanation
    blind = fresh_foreign(
        update({"@babel/new": "^1"}),
        CorrelationContext(
            as_of=AS_OF, dependencies=Lookup({"@babel/new": packument("@babel/new", FRESH)})
        ),
    )
    assert [f.severity for f in blind] == [Severity.MEDIUM]  # no watchlist, no scope to know


def test_old_or_shared_or_not_added_does_not_fire() -> None:
    old = packument("helper", OLD)
    assert not fresh_foreign(update({"helper": "^1"}), ctx(helper=old))
    # Just under the threshold fires; exactly 7 days doesn't.
    edge = packument("helper", PUBLISHED - timedelta(days=7))
    assert not fresh_foreign(update({"helper": "^1"}), ctx(helper=edge))
    near = packument("helper", PUBLISHED - timedelta(days=7) + timedelta(minutes=1))
    assert fresh_foreign(update({"helper": "^1"}), ctx(helper=near))
    # A maintainer in common (here the dependent's previous publisher) is not foreign.
    mine = packument("helper", FRESH, maintainers=("someone", "ehindero"), publisher="someone")
    assert not fresh_foreign(update({"helper": "^1"}), ctx(helper=mine))
    # Already a dependency of the previous version (only the range moved): not added.
    young = packument("helper", FRESH)
    assert not fresh_foreign(update({"helper": "^2"}, before={"helper": "^1"}), ctx(helper=young))


def test_alias_target_is_what_counts() -> None:
    record = packument("evil-pkg", FRESH)
    # Re-pointing an existing key at a new package through `npm:` adds that package.
    candidate = update({"helper": "npm:evil-pkg@1.0.0"}, before={"helper": "^1"})
    (found,) = fresh_foreign(candidate, ctx(**{"evil-pkg": record}))
    assert "`evil-pkg`" in found.explanation
    assert found.evidence[0].after == "helper: npm:evil-pkg@1.0.0"


def test_own_scope_watched_self_and_non_registry_are_exempt() -> None:
    record = packument("x", FRESH)
    lookup = Lookup({})
    context = CorrelationContext(as_of=AS_OF, watchlist=WATCHLIST, dependencies=lookup)
    deps = {
        "@mastra/core": "^1",  # own scope: only the scope's members can publish there
        "react": "^19",  # watched
        "@mastra/node-audio": "^0.1",  # itself
        "gh": "github:o/r",  # not from the registry (Stage 1's rule)
        "sib": "workspace:*",
    }
    assert not fresh_foreign(update(deps), context)
    assert lookup.asked == []  # none of them is even looked up
    # Another scope is foreign.
    assert foreign_added_dependencies(update({"@other/x": "1"}).change, WATCHLIST)
    _ = record


def test_new_package_counts_every_dependency() -> None:
    record = packument("fresh-lib", FRESH)
    new = snap("brand-new", "1.0.0", {"fresh-lib": "^1"}, published_at=PUBLISHED, publisher="me")
    (found,) = fresh_foreign(Candidate(change=Change(new=new)), ctx(**{"fresh-lib": record}))
    assert "this package: me" in found.explanation


def test_versions_after_as_of_and_removed_versions() -> None:
    # Only versions published by `as_of` count, for age and accounts.
    future = packument("late", AS_OF + timedelta(days=1))
    assert not fresh_foreign(update({"late": "^1"}), ctx(late=future))
    # A taken-down dependency keeps its version times but loses its manifests (accounts): the
    # top-level maintainers stand in; with none at all it is not evaluated, never "foreign".
    gone = packument("gone", FRESH, removed=("1.0.0",), maintainers=("sergey2016",))
    (found,) = fresh_foreign(update({"gone": "^1"}), ctx(gone=gone))
    assert found.severity is Severity.MEDIUM and "sergey2016" in found.explanation
    bare = packument("bare", FRESH, removed=("1.0.0",), maintainers=(), publisher=None)
    (info,) = fresh_foreign(update({"bare": "^1"}), ctx(bare=bare))
    assert info.severity is Severity.INFO and info.explanation.startswith(NOT_EVALUATED)
    assert "the dependency's registry record names no accounts" in info.explanation
    assert score([info]) == 0.0
    # After a takedown npm lists its own account: that is no account information either.
    held = packument("held", FRESH, removed=("1.0.0",), maintainers=("npm-support",))
    (info,) = fresh_foreign(update({"held": "^1"}), ctx(held=held))
    assert info.severity is Severity.INFO
    # A dependent without account information can't be compared either.
    nobody = update({"fresh": "^1"}, maintainers=())
    (info,) = fresh_foreign(nobody, ctx(fresh=packument("fresh", FRESH)))
    assert info.severity is Severity.INFO and "this package's registry record" in info.explanation


def test_lookups_that_failed_are_not_evaluated() -> None:
    for transient in (True, False):  # the same text either way, so a replay reads the same
        record = DependencyRecord(name="dep", status=DependencyStatus.FAILED, transient=transient)
        (info,) = fresh_foreign(update({"dep": "^1"}), ctx(dep=record))
        assert info.severity is Severity.INFO and info.weight == 0.0
        assert info.explanation == (
            f"{NOT_EVALUATED}`dep` was not checked for age and accounts: its registry record "
            "could not be fetched."
        )


def test_dependencies_over_the_limits_share_one_finding() -> None:
    capped = {
        f"dep-{i:02}": DependencyRecord(name=f"dep-{i:02}", status=DependencyStatus.CAPPED)
        for i in range(12)
    }
    fresh = packument("fresh", FRESH)
    deps = dict.fromkeys([*capped, "fresh"], "^1")
    medium, info = fresh_foreign(update(deps), ctx(fresh=fresh, **capped))
    assert medium.severity is Severity.MEDIUM and "`fresh`" in medium.explanation
    assert info.severity is Severity.INFO and info.weight == 0.0
    assert info.explanation == (
        f"{NOT_EVALUATED}12 added dependencies were not checked for age and accounts "
        "(`dep-00`, `dep-01`, `dep-02`, `dep-03`, `dep-04`, `dep-05`, `dep-06`, `dep-07`, "
        "`dep-08`, `dep-09` (+2 more)): over the dependency lookup limits (per release, or "
        "the run's cap)."
    )
    assert len(info.evidence) == 5


def test_a_dependency_published_after_its_dependent_says_after() -> None:
    later = packument("late", PUBLISHED + timedelta(minutes=30))  # still before AS_OF
    (found,) = fresh_foreign(update({"late": "^1"}), ctx(late=later))
    assert "first published 0.5 hours after this release" in found.explanation


def test_stray_time_keys_are_not_versions() -> None:
    doc = {
        "name": "dep",
        "time": {
            "created": iso(FRESH),
            "__proto__": iso(OLD),
            "constructor": iso(OLD),
            "1.0.0": iso(FRESH),
            "0.9.0": iso(FRESH - timedelta(hours=1)),  # removed in a takedown: still a version
        },
        "versions": {"1.0.0": {"name": "dep", "version": "1.0.0"}},
    }
    parsed = Packument(doc, expected_name="dep")
    assert set(parsed.version_times) == {"1.0.0", "0.9.0"}


def test_dependency_rules_are_attributed_to_stage_1_intel() -> None:
    for rule in (FreshForeignDependency(), NameEmbedsPopular(), MissingDependency()):
        assert stage_of(rule.id) == "Stage 1: intel"
    assert stage_of(UndeclaredMissing.id) == "Stage 4: correlation"
    assert stage_of("npm.dependency.added") == "Stage 1: metadata"


def test_missing_dependency_gives_nothing() -> None:
    assert not fresh_foreign(update({"nope": "^1"}), ctx())  # 404: no finding
    no_lookup = CorrelationContext(as_of=AS_OF, watchlist=WATCHLIST)
    assert not fresh_foreign(update({"nope": "^1"}), no_lookup)


@pytest.mark.parametrize(
    ("name", "embedded"),
    [
        ("easy-day-js", "dayjs"),  # prefix, separators ignored
        ("plain-crypto-js", "crypto-js"),
        ("react-typesx", "react"),  # suffix
        ("dayjs-extra", "dayjs"),
        ("day-js", None),  # only separators differ: not a prefix/suffix match
        ("dayjs", None),  # the popular name itself
        ("abcdefghi-dayjs", None),  # prefix of 9 characters
        ("abcdefgh-dayjs", "dayjs"),  # 8
        ("left-pad-x", None),  # below POPULAR_MONTHLY
        ("vue-thing", None),  # popular name shorter than EMBED_MIN_LENGTH
        ("unrelated", None),
    ],
)
def test_embedded_popular_name(name: str, embedded: str | None) -> None:
    rule = NameEmbedsPopular()
    popular = rule._popular.of(WATCHLIST)
    assert "babelcore" not in popular  # scoped names never count
    assert embedded_popular_name(name, popular) == embedded


def test_name_embeds_popular_rule() -> None:
    rule = NameEmbedsPopular()
    context = CorrelationContext(as_of=AS_OF, watchlist=WATCHLIST)
    (found,) = rule.evaluate_candidate(update({"plain-crypto-js": "^4.2.1"}), context)
    assert found.severity is Severity.LOW and found.weight == 1.0
    assert "embeds the popular package `crypto-js` (40,000,000 downloads a month)" in (
        found.explanation
    )
    assert not rule.evaluate_candidate(update({"dayjs": "^1"}), context)  # watched, exact
    assert not rule.evaluate_candidate(update({"@evil/dayjs-x": "^1"}), context)  # scoped
    # Not added (already there before), or no watchlist: nothing.
    kept = update({"easy-day-js": "^1.11.22"}, before={"easy-day-js": "^1.11.21"})
    assert not rule.evaluate_candidate(kept, context)
    bare = CorrelationContext(as_of=AS_OF)
    assert not rule.evaluate_candidate(update({"plain-crypto-js": "^4"}), bare)


def test_name_embeds_popular_is_quiet_for_the_same_accounts() -> None:
    rule = NameEmbedsPopular()
    candidate = update({"dayjs-plugin-x": "^1"}, maintainers=("ehindero",))
    # The dependent's own maintainer publishes the dependency: a helper, not a lookalike.
    own = packument("dayjs-plugin-x", OLD, maintainers=("ehindero",), publisher="ehindero")
    assert not rule.evaluate_candidate(candidate, ctx(**{"dayjs-plugin-x": own}))
    # Only an account added after `as_of` in common: still fires.
    after = packument("dayjs-plugin-x", AS_OF + timedelta(hours=1), maintainers=("ehindero",))
    assert rule.evaluate_candidate(candidate, ctx(**{"dayjs-plugin-x": after}))
    # Strangers, a dependency not looked up (over the limits, failed) or not found: fires.
    stranger = packument("dayjs-plugin-x", OLD)
    for record in (
        stranger,
        DependencyRecord(name="dayjs-plugin-x", status=DependencyStatus.CAPPED),
        DependencyRecord(name="dayjs-plugin-x", status=DependencyStatus.FAILED),
    ):
        assert rule.evaluate_candidate(candidate, ctx(**{"dayjs-plugin-x": record}))
    assert rule.evaluate_candidate(candidate, ctx())  # 404


def test_both_rules_together_score_four() -> None:
    record = packument("easy-day-js", FRESH, maintainers=("sergey2016",), publisher="sergey2016")
    candidate = update({"easy-day-js": "^1.11.21"})
    context = ctx(**{"easy-day-js": record})
    found = [
        *FreshForeignDependency().evaluate_candidate(candidate, context),
        *NameEmbedsPopular().evaluate_candidate(candidate, context),
    ]
    assert score(found) == 4.0


# `npm.dependency.missing`: names and specifiers from the live runs of 2026-10-29 - 11-08.


def missing(candidate: Candidate, context: CorrelationContext) -> list[Any]:
    return list(MissingDependency().evaluate_candidate(candidate, context))


def new_package(name: str, version: str, deps: Mapping[str, str]) -> Candidate:
    return Candidate(change=Change(new=snap(name, version, deps, published_at=PUBLISHED)))


def test_a_missing_unrelated_dependency_reports_alone() -> None:
    # The Tailwind-wrapper campaign: the payload dependency is published after the wrapper.
    candidate = new_package(
        "tailwindcss-animate-bridge",
        "2.0.8",
        {"@utilitycraft/tailwindcss-motion-atelier": "^1.0.4", "kept": "^1"},
    )
    (found,) = missing(candidate, ctx(kept=packument("kept", OLD)))  # unknown names are 404
    assert found.rule_id == "npm.dependency.missing" and found.rule_version == 6
    assert found.severity is Severity.MEDIUM and found.weight == 3.0
    assert "`@utilitycraft/tailwindcss-motion-atelier`" in found.explanation
    assert "HTTP 404" in found.explanation and "`kept`" not in found.explanation
    assert found.evidence[0].path == (
        "package.json:dependencies.@utilitycraft/tailwindcss-motion-atelier"
    )
    assert decide([found]).forwarded  # not `WEAK_ALONE`: the wrappers had no other finding
    assert stage_of(found.rule_id) == "Stage 1: intel"
    # An update that adds it fires too; one that already had it doesn't.
    deps = {"@nexlayerlabs/postcss-keyframe-utils": "^1.0.3"}
    assert missing(update(deps, name="tailwindcss-visual-kit"), ctx())
    assert not missing(update(deps, name="tailwindcss-visual-kit", before=deps), ctx())


def test_a_jsr_alias_is_info() -> None:
    """v2 (S6): `ichikara@0.1.0` aliases `npm:@jsr/sevenc-nanashi__utaformatix-ts`; JSR serves
    `@jsr/*` from npm.jsr.io, so the npm registry's 404 is expected. A look-alike scope is not."""
    deps = {"@sevenc-nanashi/utaformatix-ts": "npm:@jsr/sevenc-nanashi__utaformatix-ts@^0.4.0"}
    (found,) = missing(new_package("ichikara", "0.1.0", deps), ctx())
    assert found.severity is Severity.INFO and found.weight == 0.0
    assert "a JSR package" in found.explanation
    assert not decide([found]).forwarded
    for target in ("@jsrx/sevenc-nanashi__utaformatix-ts", "jsr"):
        (other,) = missing(new_package("ichikara", "0.1.0", {"x": f"npm:{target}@^0.4.0"}), ctx())
        assert other.severity is Severity.MEDIUM, target


def test_a_malformed_alias_is_info() -> None:
    """v4 (step 4 W13a): `@graphql-hive/gateway-runtime@3.1.2-alpha-...` (2026-12-17) declared
    `"@graphql-mesh/utils": "npm:0.108.5"` and three more like it, a publish tool's bug: the
    version is read as a package named `0.108.5`, which is 404. INFO, never forwarded."""
    deps = {
        "@graphql-mesh/fusion-runtime": "npm:3.0.15",
        "@graphql-mesh/utils": "npm:0.108.5",
        "@graphql-tools/utils": "npm:^12.0.14",
    }
    candidate = update(deps, name="@graphql-hive/gateway-runtime")
    (found,) = missing(candidate, ctx())
    assert found.severity is Severity.INFO and found.weight == 0.0
    assert found.rule_version >= 4
    assert "`0.108.5` (HTTP 404): a malformed alias (publish bug)" in found.explanation
    assert not decide([found]).forwarded


@pytest.mark.parametrize(
    "spec",
    [
        "npm:@nexlayerlabs/postcss-keyframe-utils@^1.0.4",
        "npm:@nexlayerlabs/postcss-keyframe-utils",
        "npm:postcss-keyframe-utils@1.0.4",
        "npm:postcss-keyframe-utils",
    ],
)
def test_an_alias_to_a_missing_package_still_fires(spec: str) -> None:
    """The malicious twin of W13a: the Tailwind wrapper aliasing its payload (a name, with or
    without a range) stays MEDIUM."""
    candidate = new_package("tailwindcss-visual-kit", "1.3.7", {"tailwind-keyframes": spec})
    (found,) = missing(candidate, ctx())
    assert found.severity is Severity.MEDIUM and decide([found]).forwarded


@pytest.mark.parametrize(
    ("spec", "malformed"),
    [
        ("npm:0.108.5", True),
        ("npm:^12.0.14", True),
        ("npm:1.x", True),
        ("npm:>=2 <3", True),
        ("npm:x", False),
        ("npm:lodash", False),
        ("npm:lodash@1.0.0", False),
        ("npm:@scope/pkg2@^1", False),
        ("npm:@scope/1.0.0", False),
        ("0.108.5", False),
        ("npm:", False),
    ],
)
def test_malformed_alias(spec: str, malformed: bool) -> None:
    assert malformed_alias(spec) is malformed


@pytest.mark.parametrize(
    "bundle",
    [
        {"bundleDependencies": ["@kx-internal/ui"]},
        {"bundledDependencies": ["@kx-internal/ui"]},
        {"bundleDependencies": True},
    ],
)
def test_a_bundled_dependency_is_not_missing(bundle: dict[str, object]) -> None:
    """v3 (round 11 P9): npm installs a bundled dependency from the tarball, not the registry
    (`faberloom@0.1.8-alpha.1`: every 404 was in `bundleDependencies`)."""
    new = snap("kx-app", "0.1.0", {"@kx-internal/ui": "*"}, published_at=PUBLISHED)
    manifest = {**new.manifest, **bundle}
    candidate = Candidate(change=Change(new=new.model_copy(update={"manifest": manifest})))
    (found,) = missing(candidate, ctx())
    assert found.severity is Severity.INFO and "bundled in the tarball" in found.explanation
    assert not decide([found]).forwarded
    assert bundled_dependencies({"bundleDependencies": "x"}) == frozenset()


def test_several_missing_dependencies_share_one_finding() -> None:
    deps = {f"dsh-tool-{i:02}": "^0.1.0" for i in range(12)}
    (found,) = missing(new_package("@capyclaw/ppt-suite", "2.4.0", deps), ctx())
    assert "`dsh-tool-00`" in found.explanation and "(+2 more)" in found.explanation
    assert len(found.evidence) == 5


def test_only_a_404_counts() -> None:
    candidate = update({"helper": "^1"}, name="wrapper")
    for status in (DependencyStatus.FAILED, DependencyStatus.CAPPED):
        record = DependencyRecord(name="helper", status=status, transient=True)
        assert not missing(candidate, ctx(helper=record))  # not evaluated, never "missing"
    assert not missing(candidate, ctx(helper=packument("helper", FRESH)))
    assert not missing(candidate, CorrelationContext(as_of=AS_OF, watchlist=WATCHLIST))
    # Own scope, watched and non-registry dependencies are never looked up.
    lookup = Lookup({})
    context = CorrelationContext(as_of=AS_OF, watchlist=WATCHLIST, dependencies=lookup)
    exempt = {"@mastra/core": "^1", "react": "^19", "gh": "github:o/r", "s": "workspace:*"}
    assert not missing(update(exempt), context)
    assert lookup.asked == []


def sibling(target: str, spec: str, own: str, version: str = "1.0.0") -> str | None:
    change = new_package(own, version, {target: spec}).change
    return sibling_reason(AddedDependency(key=target, spec=spec, target=target), change, WATCHLIST)


def test_siblings_are_info() -> None:
    # Release trains: the specifier is the release's own version.
    assert sibling("@allyhub-next/scaffold", "0.2.0-next.4", "allyhub", "0.2.0-next.4") == (
        "its specifier is this release's own version (0.2.0-next.4)"
    )
    assert sibling("text-engine", "=0.32.0", "domotion-svg", "0.32.0")
    assert sibling("x-core", "npm:y-core@1.2.0", "app", "1.2.0")  # an alias's version
    # Not a range: a campaign wrapper asked for `^1.0.1` of its payload at its own 1.0.1.
    assert (
        sibling("@claudeorg/universal-code-generator", "^1.0.1", "fast-deep-thinking", "1.0.1")
        is None
    )
    # Platform builds and other names that extend the package's, either way round.
    assert sibling("envdoc-cli-linux-x64", "0.1.3", "envdoc-cli", "0.1.2") == (
        "its name extends `envdoc-cli`"
    )
    assert sibling("@armyantsec/codegravity-darwin-x64", "^0.1", "codegravity")
    assert sibling("dsh-cli", "^0.1.0", "dsh-cli-flow")
    assert sibling("monolith-core-database", "^1.0.0", "monolith-core-cli") == (
        "its name starts with this package's `monolith`"
    )
    # A scope kin to a part of the package's name (equal, or one starts the other).
    assert sibling("@ocean/core", "2.0.0", "@amoree-code/ocean") == (
        "its scope `@ocean` matches this package's name"
    )
    assert sibling("@ranu/core", "0.1.0", "@ranujs/adapter-vercel", "0.1.6")
    assert sibling("@materialinstruments/colorscope", "10.2.1", "@instruments/materia-ui")
    candidate = new_package("envdoc-cli", "0.1.2", {"envdoc-cli-darwin-arm64": "0.1.2"})
    (found,) = missing(candidate, ctx())
    assert found.severity is Severity.INFO and found.weight == 0.0
    assert "`envdoc-cli-darwin-arm64` (HTTP 404): its specifier is this release's own version" in (
        found.explanation
    )
    assert not decide([found]).forwarded and score([found]) == 0.0
    many = {f"envdoc-cli-{i:02}": "^9" for i in range(11)}
    (found,) = missing(new_package("envdoc-cli", "0.1.2", many), ctx())
    assert found.explanation.startswith("Depends on 11 package(s)") and "(+1 more)" in (
        found.explanation
    )


def test_popular_or_short_names_make_no_kin() -> None:
    # Every campaign wrapper's payload is unrelated, though some share `tailwindcss`, `postcss`.
    for target, spec, own, version in (
        (
            "@utilitycraft/tailwindcss-motion-atelier",
            "^1.0.4",
            "tailwindcss-animate-bridge",
            "2.0.8",
        ),
        ("@scott-rogers/postcss-signal-bridge", "^1.0.5", "signalledger-diagnostics", "2.0.8"),
        ("@doublekk61_pro/postcss-motion-animation", "1.0.4", "framer-motionanimate", "14.7.2"),
        ("@unipswap/postcss-animate-units", "^1.0.5", "tailwind-animatrix", "1.0.7"),
    ):
        assert sibling(target, spec, own, version) is None
    assert sibling("@tailwindcss-x/y", "^1", "tailwindcss-pixel-tools") is None  # watched part
    assert sibling("postcss-evil", "^1", "postcss") is None  # extends a watched name
    assert sibling("@vk/helper", "dev", "vk-scheduler") is None  # `vk` is too short
    assert sibling("vk-helper", "dev", "vk-scheduler") is None
    assert sibling("postcss-units", "^1", "postcss-motion-kit") is None  # a watched first part
    assert sibling("@pro/x", "^1", "prompt-kit") is None  # a 3-letter prefix is not kin
    bare = sibling_reason(
        AddedDependency(key="react-x", spec="^1", target="react-x"),
        new_package("react", "1.0.0", {}).change,
        None,
    )
    assert bare == "its name extends `react`"  # without a watchlist nothing is popular


# `npm.dependency.missing` v5 and `fresh-foreign` v5 (step 4 W17): a dependency the registry
# has but npm can't install. Shapes from the live runs of 2026-12-17/18.
STUB_MANIFEST: Mapping[str, Any] = {
    "stub": True,
    "description": "Temporary package placeholder for staged publishing",
}


def registry(
    name: str,
    versions: Sequence[tuple[str, datetime, str | None, Mapping[str, Any]]],
    *,
    maintainers: Sequence[str] = (),
    removed: Sequence[str] = (),
    unpublished: datetime | None = None,
) -> DependencyRecord:
    """A packument for `name` with `versions` (version, publish time, publisher, extra manifest
    keys), run through the real parser. Versions in `removed` keep only their `time` entry;
    `unpublished`: the whole package was unpublished then (every version removed)."""
    people = [{"name": m} for m in maintainers]
    if unpublished is not None:
        removed = [v for v, _, _, _ in versions]
        gone = {"time": iso(unpublished), "versions": removed}
    doc: dict[str, Any] = {
        "name": name,
        "maintainers": people,
        "time": {v: iso(t) for v, t, _, _ in versions}
        | ({"unpublished": gone} if unpublished is not None else {}),
        "versions": {
            v: {
                "name": name,
                "version": v,
                "maintainers": [{"name": who}] if who else [],
                "_npmUser": {"name": who} if who else None,
                **extra,
            }
            for v, _, who, extra in versions
            if v not in removed
        },
    }
    return dependency_record(Packument(doc, expected_name=name))


CAMPAIGN = "rtrtrtrtrtrtr343rere"  # published the wrapper and created the stub
STAGED = PUBLISHED - timedelta(minutes=2)


def wrapper(spec: str = "^1.0.4") -> Candidate:
    """`tailwind-animated-css-plugin@3.2.9` (MAL-2026-22015): a new package whose plugin
    requires its payload dependency."""
    new = snap(
        "tailwind-animated-css-plugin",
        "3.2.9",
        {"postcss": "^8.4.5", "postcss-animated-css-plugin": spec},
        published_at=PUBLISHED,
        publisher=CAMPAIGN,
        maintainers=(CAMPAIGN,),
    )
    return Candidate(change=Change(new=new))


def payload(*versions: tuple[str, datetime, str | None, Mapping[str, Any]]) -> CorrelationContext:
    stub = ("0.0.0-stage", STAGED, CAMPAIGN, STUB_MANIFEST)
    record = registry("postcss-animated-css-plugin", versions or (stub,), maintainers=(CAMPAIGN,))
    return ctx(**{"postcss-animated-css-plugin": record})


def test_a_stub_only_dependency_fires_whoever_created_it() -> None:
    """The live miss: `^1.0.4` of a dependency whose only version is a `0.0.0-stage` stub
    created by the wrapper's own account. The registry answers 200, so v4 saw nothing, and the
    shared account kept `fresh-foreign` quiet."""
    candidate, context = wrapper(), payload()
    (found,) = missing(candidate, context)
    assert found.rule_version == 6
    assert (found.severity, found.weight) == (Severity.MEDIUM, 3.0)
    assert found.explanation.startswith(
        "Depends on `postcss-animated-css-plugin` (only registry placeholders: 0.0.0-stage), "
        "which npm could not install from the registry when this run looked"
    )
    assert found.evidence[0].path == "package.json:dependencies.postcss-animated-css-plugin"
    assert found.evidence[0].after == "postcss-animated-css-plugin: ^1.0.4"
    assert decide([found]).forwarded and score([found]) == 3.0
    # Any range: no version but the stub.
    for spec in ("*", "", "latest", "1.0.4", "npm:postcss-animated-css-plugin@^1"):
        assert [f.severity for f in missing(wrapper(spec), context)] == [Severity.MEDIUM], spec
    # `fresh-foreign` leaves it to this rule: no finding, rather than "same author, clear".
    assert not fresh_foreign(candidate, context)


def test_a_range_nothing_satisfies_fires() -> None:
    """Real versions exist, but none in the declared range: installing fails until someone
    publishes one that fits."""
    real: tuple[str, datetime, str | None, Mapping[str, Any]] = ("0.1.0", OLD, "stranger", {})
    context = payload(real, ("1.0.3", FRESH, "stranger", {}))
    (found,) = missing(wrapper("^1.0.4"), context)
    assert found.severity is Severity.MEDIUM
    assert "(no version satisfies `^1.0.4`; it has 0.1.0, 1.0.3)" in found.explanation
    # Prereleases count only when the range names one on the same version, as npm reads it.
    beta = payload(("1.0.4-beta.2", FRESH, "stranger", {}))
    assert missing(wrapper("^1.0.4"), beta)
    assert not missing(wrapper("^1.0.4-beta.1"), beta)
    # A loose range, as npm parses it.
    assert not missing(wrapper("~ 1.0.3"), context)
    many = payload(*((f"0.{i}.0", OLD + timedelta(days=i), "stranger", {}) for i in range(8)))
    (found,) = missing(wrapper("^1.0.4"), many)
    assert "it has 0.3.0, 0.4.0, 0.5.0, 0.6.0, 0.7.0 (+3 earlier))" in found.explanation


def test_a_satisfiable_dependency_gives_nothing() -> None:
    context = payload(("0.0.0-stage", OLD, CAMPAIGN, STUB_MANIFEST), ("1.0.5", FRESH, CAMPAIGN, {}))
    alias = "npm:postcss-animated-css-plugin@^1.0.0"
    for spec in ("^1.0.4", "1.0.5", "*", "", "latest", "next", ">=1", alias):
        assert not missing(wrapper(spec), context), spec
    # `*` takes `latest`, even a prerelease; a tag may name any version (no dist-tags here).
    beta = payload(("2.0.0-rc.1", FRESH, "stranger", {}))
    for spec in ("*", "", "beta"):
        assert not missing(wrapper(spec), beta), spec
    # A version the registry no longer lists still counts: the record can't say when it went
    # (a DataDog evaluation looks packuments up long after the takedown).
    removed = registry(
        "postcss-animated-css-plugin", [("1.0.4", FRESH, "stranger", {})], removed=("1.0.4",)
    )
    assert not missing(wrapper(), ctx(**{"postcss-animated-css-plugin": removed}))


def test_versions_after_as_of_do_not_install() -> None:
    late = payload(("1.0.4", AS_OF + timedelta(minutes=5), "stranger", {}))
    (found,) = missing(wrapper(), late)
    assert "(no version published by this run's as-of time)" in found.explanation
    stub_then_late = payload(
        ("0.0.0-stage", STAGED, CAMPAIGN, STUB_MANIFEST),
        ("1.0.4", AS_OF + timedelta(minutes=5), CAMPAIGN, {}),
    )
    (found,) = missing(wrapper(), stub_then_late)
    assert "(only registry placeholders: 0.0.0-stage)" in found.explanation


def test_a_dependency_unpublished_by_as_of_fires() -> None:
    """npm unpublished the whole package (`time.unpublished`): nothing to install. When that
    happened after `as_of` (a DataDog evaluation looks it up months later), its versions
    still count."""
    versions: list[tuple[str, datetime, str | None, Mapping[str, Any]]] = [
        ("1.0.4", FRESH, "stranger", {})
    ]
    gone = registry("postcss-animated-css-plugin", versions, unpublished=STAGED)
    assert gone.unpublished_at == STAGED and not any(v.placeholder for v in gone.versions)
    context = ctx(**{"postcss-animated-css-plugin": gone})
    (found,) = missing(wrapper(), context)
    assert found.severity is Severity.MEDIUM
    assert f"(unpublished at {STAGED.isoformat()})" in found.explanation
    assert not fresh_foreign(wrapper(), context)  # `missing` reports it
    later = registry("postcss-animated-css-plugin", versions, unpublished=AS_OF + timedelta(1))
    context = ctx(**{"postcss-animated-css-plugin": later})
    assert not missing(wrapper(), context)
    assert [f.severity for f in fresh_foreign(wrapper(), context)] == [Severity.INFO]


def test_a_security_holder_only_dependency_fires() -> None:
    """npm took the dependency down and left `0.0.1-security`: nothing to install. The holder
    is npm's when npm's account published it; v5 counted the version string from anyone, and
    this test said so (ultrareview of #7, finding 9: that is the bug, see below)."""
    holder = ("0.0.1-security", FRESH, "npm", {"description": "security holding package"})
    (found,) = missing(wrapper(), payload(holder))
    assert found.severity is Severity.MEDIUM
    assert "(only registry placeholders: 0.0.1-security)" in found.explanation
    # The campaign's own `0.0.1-security` is a release; `^1.0.4` still finds nothing in it.
    own = ("0.0.1-security", FRESH, CAMPAIGN, {"description": "security holding package"})
    (found,) = missing(wrapper(), payload(own))
    assert found.severity is Severity.MEDIUM
    assert "(no version satisfies `^1.0.4`; it has 0.0.1-security)" in found.explanation
    # The holder plus taken-down versions that would fit: they still count (see above).
    taken = registry(
        "postcss-animated-css-plugin",
        [("1.0.4", OLD, "stranger", {}), ("0.0.1-security", FRESH, "npm", {})],
        removed=("1.0.4",),
    )
    assert not missing(wrapper(), ctx(**{"postcss-animated-css-plugin": taken}))


def test_a_security_version_from_another_account_is_a_release() -> None:
    """Ultrareview of #7, finding 9 (`fresh-foreign` v6, `missing` v6): anyone can publish
    `0.0.1-security`. A stranger's, with an install hook, under a sibling's name: v5 called it
    a placeholder, so `fresh-foreign` gave nothing and `missing` only its sibling INFO."""
    armed = {"scripts": {"postinstall": "node setup.js"}}
    record = registry(
        "node-audio-core",
        [("0.0.1-security", FRESH, "stranger", armed)],
        maintainers=("stranger",),
    )
    assert [v.placeholder for v in record.versions] == [False]
    for spec in ("0.0.1-security", "^0.0.1-security", "*", "latest"):
        candidate = update({"node-audio-core": spec})
        context = ctx(**{"node-audio-core": record})
        (found,) = fresh_foreign(candidate, context)
        assert (found.severity, found.rule_version) == (Severity.MEDIUM, 6)
        assert "(stranger; this package: ehindero)" in found.explanation
        assert not missing(candidate, context)
    # npm's own holder under the same name is still a placeholder: `missing`'s sibling INFO.
    npm_holder = registry("node-audio-core", [("0.0.1-security", FRESH, "npm", {})])
    context = ctx(**{"node-audio-core": npm_holder})
    candidate = update({"node-audio-core": "0.0.1-security"})
    assert not fresh_foreign(candidate, context)
    (found,) = missing(candidate, context)
    assert found.severity is Severity.INFO
    assert "(only registry placeholders: 0.0.1-security)" in found.explanation


def test_a_stub_with_install_code_is_not_a_placeholder() -> None:
    """`stub` is the publisher's to set: a "stub" with scripts or dependencies is a release of
    its own (read in the feed), not a registry placeholder."""
    armed = ("0.0.0-stage", STAGED, CAMPAIGN, {**STUB_MANIFEST, "scripts": {"install": "x"}})
    context = payload(armed)
    (found,) = missing(wrapper("^1.0.4"), context)
    assert "(no version satisfies `^1.0.4`; it has 0.0.0-stage)" in found.explanation
    assert not missing(wrapper("*"), context)


def test_siblings_and_exemptions_are_info_for_any_state() -> None:
    """The 28 sibling edges of the 24 live runs: `oxstyle@0.0.1` asked for its own version of
    platform builds that were still stubs, `com.hydrocraft.*` for `com.unity.*` versions the
    registry has only as holders or not in the range."""
    stubs = {
        f"oslint-napi-{arch}": registry(
            f"oslint-napi-{arch}", [("0.0.0-stage", OLD, None, STUB_MANIFEST)]
        )
        for arch in ("darwin-arm64", "linux-x64-gnu")
    }
    candidate = new_package("oxstyle", "0.0.1", dict.fromkeys(stubs, "0.0.1"))
    (found,) = missing(candidate, ctx(**stubs))
    assert (found.severity, found.weight) == (Severity.INFO, 0.0)
    assert (
        "`oslint-napi-darwin-arm64` (only registry placeholders: 0.0.0-stage): its specifier is "
        "this release's own version (0.0.1)"
    ) in found.explanation
    assert not decide([found]).forwarded
    # As the run saw them: the stub and 0.0.1 published, then the whole package unpublished.
    gone = registry(
        "oslint-napi-darwin-arm64",
        [("0.0.0-stage", OLD, None, STUB_MANIFEST), ("0.0.1", FRESH, None, {})],
        unpublished=FRESH + timedelta(minutes=2),
    )
    single = new_package("oxstyle", "0.0.1", {"oslint-napi-darwin-arm64": "0.0.1"})
    (found,) = missing(single, ctx(**{"oslint-napi-darwin-arm64": gone}))
    assert found.severity is Severity.INFO and "(unpublished at " in found.explanation
    unity = {
        "com.unity.inputsystem": registry(
            "com.unity.inputsystem", [("1.0.0", OLD, "baljeetkumawat1.3", {})]
        ),
        "com.unity.burst": registry(
            "com.unity.burst", [("0.0.1-security", OLD, "npm", {})], maintainers=("npm",)
        ),
    }
    deps = {"com.unity.inputsystem": "1.7.0", "com.unity.burst": "1.8.0"}
    (found,) = missing(new_package("com.hydrocraft.water", "1.2.2", deps), ctx(**unity))
    assert found.severity is Severity.INFO
    assert "`com.unity.burst` (only registry placeholders: 0.0.1-security): its name" in (
        found.explanation
    )
    assert "`com.unity.inputsystem` (no version satisfies `1.7.0`; it has 1.0.0)" in (
        found.explanation
    )
    # A bundled dependency is installed from the tarball, whatever the registry holds.
    new = snap("kx-app", "0.1.0", {"stubbed": "^1"}, published_at=PUBLISHED)
    manifest = {**new.manifest, "bundleDependencies": ["stubbed"]}
    bundled = Candidate(change=Change(new=new.model_copy(update={"manifest": manifest})))
    stub = registry("stubbed", [("0.0.0-stage", OLD, None, STUB_MANIFEST)])
    (found,) = missing(bundled, ctx(stubbed=stub))
    assert found.severity is Severity.INFO and "bundled in the tarball" in found.explanation


def test_unrelated_and_siblings_split_and_404s_list_their_state() -> None:
    stub = registry("postcss-animated-css", [("0.0.0-stage", STAGED, CAMPAIGN, STUB_MANIFEST)])
    deps = {
        "postcss-animated-css": "^2.0.3",  # tailwind-animated-css@3.2.7's payload
        "gone-dep": "^1",  # 404
        "tailwind-animated-css-darwin-x64": "3.2.7",  # 404, a platform build
    }
    candidate = new_package("tailwind-animated-css", "3.2.7", deps)
    unrelated, siblings = missing(candidate, ctx(**{"postcss-animated-css": stub}))
    assert unrelated.severity is Severity.MEDIUM
    assert unrelated.explanation.startswith(
        "Depends on `gone-dep` (HTTP 404), `postcss-animated-css` (only registry "
        "placeholders: 0.0.0-stage), which npm could not install"
    )
    assert [e.path for e in unrelated.evidence] == [
        "package.json:dependencies.gone-dep",
        "package.json:dependencies.postcss-animated-css",
    ]
    assert siblings.severity is Severity.INFO
    assert "`tailwind-animated-css-darwin-x64` (HTTP 404): its specifier" in siblings.explanation


def test_fresh_foreign_does_not_count_a_placeholder_as_the_author() -> None:
    """v5: the stub's creator published nothing in it. A dependency whose stub the dependent's
    account created, then published by a stranger, is from unrelated accounts."""
    record = registry(
        "helper",
        [("0.0.0-stage", FRESH, "ehindero", STUB_MANIFEST), ("1.0.0", FRESH, "stranger", {})],
        maintainers=("ehindero", "stranger"),
    )
    (found,) = fresh_foreign(update({"helper": "^1"}), ctx(helper=record))
    assert found.severity is Severity.MEDIUM and found.rule_version == 6
    assert "(stranger; this package: ehindero)" in found.explanation
    # Its age counts from its first version, the stub included.
    assert "0.0.0-stage published" in (found.evidence[1].snippet or "")
    # The real version by the dependent's own account is the same author, as before.
    own = registry(
        "helper",
        [("0.0.0-stage", FRESH, "stranger", STUB_MANIFEST), ("1.0.0", FRESH, "ehindero", {})],
    )
    assert not fresh_foreign(update({"helper": "^1"}), ctx(helper=own))
    # Only placeholders by `as_of`: `npm.dependency.missing` reports it, whoever made them.
    for who in ("stranger", "ehindero"):
        stub = registry("helper", [("0.0.0-stage", FRESH, who, STUB_MANIFEST)])
        assert not fresh_foreign(update({"helper": "^1"}), ctx(helper=stub))
        assert missing(update({"helper": "^1"}, name="wrapper"), ctx(helper=stub))
    # `name-embeds-popular` keeps its account check as it was (placeholders included).
    stub = registry("easy-day-js", [("0.0.0-stage", FRESH, "ehindero", STUB_MANIFEST)])
    assert not list(
        NameEmbedsPopular().evaluate_candidate(
            update({"easy-day-js": "^1"}), ctx(**{"easy-day-js": stub})
        )
    )


def test_dependency_record_flags_placeholders() -> None:
    record = registry(
        "dep",
        [
            ("0.0.0-stage", OLD, "someone", STUB_MANIFEST),
            ("0.0.0-stage-armed", OLD, "someone", {"stub": True}),  # not the stub's version
            ("0.0.1-security", FRESH, "npm", {}),
            ("1.0.0", OLD, "someone", {}),
            ("2.0.0", OLD, "npm", {"stub": True, "scripts": {"x": "y"}}),  # npm's own stub
        ],
        removed=("0.0.1-security",),
    )
    flags = {v.version: v.placeholder for v in record.versions}
    assert flags == {
        "0.0.0-stage": True,
        "0.0.0-stage-armed": False,
        "0.0.1-security": True,  # unlisted: no publisher to check
        "1.0.0": False,
        "2.0.0": True,
    }
    # Listed, only npm's own account's is a placeholder (ultrareview of #7, finding 9).
    for who, placeholder in (("npm", True), ("someone", False), (None, False)):
        listed = registry("dep", [("0.0.1-security", FRESH, who, {})])
        assert [v.placeholder for v in listed.versions] == [placeholder]


def test_missing_stays_a_declared_only_follow_on_rule() -> None:
    assert "npm.dependency.missing" in FOLLOW_ON_ALONE
    assert "npm.dependency.missing" in DECLARED_ONLY


def with_undeclared(candidate: Candidate, *names: str) -> Candidate:
    """`candidate` with Stage 3's `npm.undeclared-package` naming `names`."""
    finding = Finding(
        rule_id="npm.undeclared-package",
        rule_version=2,
        severity=Severity.INFO,
        weight=0.0,
        title="t",
        explanation="e",
        evidence=tuple(
            Evidence(
                kind=EvidenceKind.FILE_SPAN,
                path="src/motion.js",
                line_start=5,
                line_end=5,
                snippet=f"[{n}] const u = require('{n}');",
            )
            for n in names
        ),
    )
    return candidate.model_copy(update={"findings": (finding,)})


def undeclared_missing(candidate: Candidate, context: CorrelationContext) -> list[Any]:
    return list(UndeclaredMissing().evaluate_candidate(candidate, context))


def test_an_undeclared_missing_package_reports_alone() -> None:
    """`tailwind-animate-engine@1.0.6` required `@unipswap/postcss-animate-units` without
    declaring it; the name was published after the wrapper."""
    candidate = with_undeclared(
        new_package("tailwind-animate-engine", "1.0.6", {"postcss": "^8"}),
        "@unipswap/postcss-animate-units",
        "kept",
    )
    (found,) = undeclared_missing(candidate, ctx(kept=packument("kept", OLD)))
    assert found.rule_id == "npm.undeclared.missing" and found.rule_version == 1
    assert (found.severity, found.weight) == (Severity.MEDIUM, 3.0)
    assert "`@unipswap/postcss-animate-units`" in found.explanation
    assert "HTTP 404" in found.explanation and "`kept`" not in found.explanation
    assert [(e.path, e.line_start) for e in found.evidence] == [("src/motion.js", 5)]
    assert decide([found]).forwarded
    assert stage_of(found.rule_id) == "Stage 4: correlation"
    # Without Stage 3's finding, or without a lookup, nothing.
    assert not undeclared_missing(new_package("x", "1.0.0", {}), ctx())
    assert not undeclared_missing(candidate, CorrelationContext(as_of=AS_OF))


def test_undeclared_lookups_leave_out_what_needs_no_lookup() -> None:
    candidate = with_undeclared(
        new_package("@acme/ocean-ui", "1.0.0", {}),
        "@acme/ocean-core",  # own scope: only its members can publish there
        "react",  # watched: it exists
        "ocean-ui-icons",  # a sibling: its name extends this package's
        "@acme/ocean-core",
        "stranger",
    )
    assert [u.name for u in undeclared_lookups(candidate, WATCHLIST)] == ["stranger"]
    assert [u.name for u in undeclared_lookups(candidate, None)] == ["react", "stranger"]


def test_an_undeclared_lookup_that_failed_is_not_evaluated() -> None:
    candidate = with_undeclared(new_package("wrapper", "1.0.0", {}), "helper", "other")
    for status in (DependencyStatus.FAILED, DependencyStatus.CAPPED):
        record = DependencyRecord(name="helper", status=status, transient=True)
        found = undeclared_missing(candidate, ctx(helper=record, other=packument("other", OLD)))
        ((severity, weight, text),) = [(f.severity, f.weight, f.explanation) for f in found]
        assert (severity, weight) == (Severity.INFO, 0.0)  # never "missing" (decision 0009)
        assert text.startswith(NOT_EVALUATED) and "`helper`" in text
    assert not undeclared_missing(
        candidate, ctx(helper=packument("helper", FRESH), other=packument("other", OLD))
    )
