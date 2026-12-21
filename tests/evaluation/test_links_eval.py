"""`eval links` (`evaluation/links_eval.py`, step 4 W23): the store replayed in time order.
Inert fixtures only."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from kitsunox.core.models import (
    Candidate,
    Change,
    Finding,
    PackageVersionRef,
    PublishInfo,
    Severity,
    StageDecision,
    VersionSnapshot,
)
from kitsunox.evaluation.dataset import EvalDataset, EvalSample
from kitsunox.evaluation.links_eval import (
    SEED_LAG,
    SampleKeys,
    Timed,
    campaign_findings,
    keyed_store,
    keys_cache_name,
    replay_links,
)
from kitsunox.evaluation.static_eval import StaticRules
from kitsunox.stages.correlate import STAGE_ID
from kitsunox.stages.links import CampaignLink, LinkStore, ReleaseKeys
from kitsunox.stages.static import Unavailable

T0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
ACCOUNT = ("email", "attacker@example.invalid")


def timed(package: str, hours: float, *, malicious: bool = True) -> Timed:
    return Timed(
        key=package,
        package=package,
        version="1.0.0",
        published=T0 + timedelta(hours=hours),
        malicious=malicious,
    )


OPEN: list[LinkStore] = []


@pytest.fixture(autouse=True)
def _close_stores() -> Iterator[None]:
    yield
    while OPEN:
        OPEN.pop().close()


def store(*items: Timed) -> LinkStore:
    found = LinkStore(":memory:")
    OPEN.append(found)
    found.add_releases(
        ReleaseKeys(i.package, i.version, i.published, i.published, "r", True, (ACCOUNT,))
        for i in items
    )
    return found


def always(key: str, links: tuple[CampaignLink, ...]) -> bool:
    return True


def test_a_seed_is_known_two_hours_after_its_release() -> None:
    order = [timed("seed", 0), timed("too-soon", 1), timed("later", 3)]
    links = replay_links(store(*order), order, {"seed": True}, always)
    assert sorted(links) == ["later"]
    assert links["later"][0].seed_known_at == T0 + SEED_LAG


def test_no_seed_from_the_future_whatever_the_input_order() -> None:
    order = [timed("later", 5), timed("seed", 10), timed("before", 1)]
    assert replay_links(store(*order), order, {"seed": True}, always) == {}


def test_pass_mode_seeds_at_release_and_looks_up_at_the_end_of_the_tick() -> None:
    order = [timed("seed", 0), timed("same-tick", 0.5)]
    assert replay_links(store(*order), order, {"seed": True}, always) == {}
    assert sorted(replay_links(store(*order), order, {"seed": True}, always, mode="pass")) == [
        "same-tick"
    ]


def test_linked_and_reported_malicious_samples_seed_in_turn() -> None:
    order = [timed("seed", 0), timed("second", 3), timed("third", 6)]
    # Only the first seed's account is new-like and shared by all: each link is to the
    # earliest seed; "second" becomes a seed too, so "third" links to both.
    links = replay_links(store(*order), order, {"seed": True}, always)
    assert [link.seed for link in links["third"]] == ["seed@1.0.0", "second@1.0.0"]
    # A benign sample, or one the links don't make reported, never seeds.
    order[1] = timed("second", 3, malicious=False)
    links = replay_links(store(*order), order, {"seed": True}, always)
    assert [link.seed for link in links["third"]] == ["seed@1.0.0"]
    links = replay_links(store(*order), order, {"seed": True}, lambda *_: False)
    assert [link.seed for link in links["third"]] == ["seed@1.0.0"]


def test_campaign_findings_code_medium() -> None:
    link = CampaignLink(
        family="code",
        kind="sha256",
        key="ab" * 32,
        path="index.js",
        seed="seed@1.0.0",
        seed_path="index.js",
        seed_source="verdict",
        seed_known_at=T0,
        seed_published_at=T0,
        days_after_seed=1.0,
    )
    candidate = Candidate(
        change=Change(
            new=VersionSnapshot(
                ref=PackageVersionRef(ecosystem="npm", name="x", version="1.0.0"),
                publish=PublishInfo(published_at=T0),
                manifest={},
            )
        ),
        history=(StageDecision(stage=STAGE_ID, forwarded=False, reason="r"),),
    )
    (low,) = campaign_findings((link,), candidate)
    (medium,) = campaign_findings((link,), candidate, code_medium=True)
    assert isinstance(low, Finding) and low.severity is Severity.LOW
    assert (medium.severity, medium.weight) == (Severity.MEDIUM, 3.0)


def test_keyed_store_is_cached(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from kitsunox.evaluation import links_eval

    samples = [
        EvalSample(
            ref=PackageVersionRef(ecosystem="npm", name=name, version="1.0.0"),
            run_id="r",
            label=label,
            shape="A",
            watched=False,
            settled=True,
        )
        for name, label in (("a", "malicious"), ("b", "benign"), ("c", "malicious"))
    ]
    calls: list[str] = []

    def keys(files: object, change: Change, sample: EvalSample) -> SampleKeys | None:
        calls.append(sample.ref.name)
        if sample.ref.name == "c":
            return None  # no publish time
        at = T0 + timedelta(hours=len(calls))
        release = ReleaseKeys(sample.ref.name, "1.0.0", at, at, "r", True, (ACCOUNT,))
        return SampleKeys(release=release, files=())

    monkeypatch.setattr(links_eval, "sample_keys", keys)
    dataset = cast(EvalDataset, SimpleNamespace(samples=samples))
    cache = tmp_path / keys_cache_name("ab" * 32)
    changes = {s.key: cast(Change, None) for s in samples}
    files = cast(StaticRules, None)
    first = keyed_store(dataset, changes, files, tmp_path / "one.sqlite", cache)
    again = keyed_store(dataset, changes, files, tmp_path / "two.sqlite", cache)
    assert calls == ["a", "b", "c"]
    assert first == again and [t.package for t in again] == ["a", "b"]
    assert [t.malicious for t in again] == [True, False]
    with LinkStore(tmp_path / "two.sqlite") as found:
        assert found.counts()["release"] == 2 and found.counts()["seed"] == 0


def test_the_key_cache_names_the_key_code(monkeypatch: pytest.MonkeyPatch) -> None:
    """Review fix: the cache name changes with the code and constants that make the keys
    (v1 named `KEYS_VERSION` and `NEW_PACKAGE_DAYS` only, so a changed `MIN_TOKENS`, band
    count or extractor reused stale keys)."""
    from kitsunox.evaluation import links_eval

    name = keys_cache_name("ab" * 32)
    assert links_eval.keys_code() in name
    other = links_eval.keys_code(("kitsunox.util.sketch",))
    assert other != links_eval.keys_code()
    monkeypatch.setattr(links_eval, "KEYS_VERSION", 99)
    assert keys_cache_name("ab" * 32) != name
    monkeypatch.setattr(links_eval, "KEYS_VERSION", links_eval.KEYS_VERSION)


def test_a_store_built_without_a_base_now_cached_is_rebuilt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from kitsunox.evaluation import links_eval

    sample = EvalSample(
        ref=PackageVersionRef(ecosystem="npm", name="a", version="1.0.1"),
        run_id="r",
        label="malicious",
        shape="A",
        watched=False,
        settled=True,
    )
    calls: list[str] = []

    def keys(files: object, change: Change, found: EvalSample) -> SampleKeys | None:
        calls.append(found.ref.name)
        release = ReleaseKeys("a", "1.0.1", T0, T0, "r", True, (ACCOUNT,))
        return SampleKeys(release=release, files=(), base_missing=True)

    class Files:
        base: object = Unavailable(reason="not cached")

        def sample_files(self, change: Change, found: EvalSample) -> tuple[object, object]:
            return {}, self.base

        def note(self, key: str) -> None:
            pass

    monkeypatch.setattr(links_eval, "sample_keys", keys)
    dataset = cast(EvalDataset, SimpleNamespace(samples=[sample]))
    changes = {sample.key: cast(Change, None)}
    files = Files()
    cache = tmp_path / keys_cache_name("cd" * 32)
    keyed_store(dataset, changes, cast(StaticRules, files), tmp_path / "1.sqlite", cache)
    keyed_store(dataset, changes, cast(StaticRules, files), tmp_path / "2.sqlite", cache)
    assert calls == ["a"]  # the base is still missing: the cache holds
    files.base = {"package.json": b"{}"}
    keyed_store(dataset, changes, cast(StaticRules, files), tmp_path / "3.sqlite", cache)
    assert calls == ["a", "a"]


def test_held_out_samples_never_seed() -> None:
    """Review fix: the tuning half's gains are seeded by the tuning half (and unsplit samples)
    only; a held-out seed linked tuning samples, so held-out knowledge leaked into them."""
    from kitsunox.evaluation import links_eval
    from kitsunox.evaluation.metrics import Outcome
    from kitsunox.evaluation.split import HELD

    order = [
        links_eval.Timed(key=k, package=k, version="1.0.0", published=T0, malicious=True)
        for k in ("tune", "held", "unsplit", "own-record")
    ]
    base = {
        "tune": (True, Outcome(forwarded=True)),
        "held": (True, Outcome(forwarded=True)),
        "unsplit": (True, None),
        "own-record": (True, Outcome(forwarded=True, self_known_only=True)),
    }
    halves = {"tune": "tune", "held": HELD}
    assert links_eval.initial_seeds(order, base, halves) == {
        "tune": True,
        "held": False,
        "unsplit": True,
        "own-record": False,
    }
