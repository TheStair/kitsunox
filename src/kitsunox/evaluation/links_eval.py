"""`eval links`: the link store replayed over a dataset in time order (step 4 W23, decision
0037). What would the campaign rules have added, had every malicious sample the pipeline caught
been confirmed by a reviewer?

1. **Keys.** Every sample goes into a throwaway `LinkStore` as live Stages 1 and 3 would put
   it: its account keys (`ecosystems.npm.links.account_keys`), whether its package was new
   (`new_like`, from the first release in the sample's own packument, as gate 1's `young`
   route reads it), and its new or changed role files (`file_keys`; the base is the previous
   release's tarball from the evaluation's cache, never the network: a base not cached counts
   as no base, and every role file as new).
2. **Seeds.** A malicious sample the `full` dump reports (`FunnelPredictor`), not on its own
   OSV record alone and not in the held-out half (`initial_seeds`), is a seed known
   `SEED_LAG` (2 h) after its release: one tick and a reviewer's verdict. Held-out samples
   never seed, so the tuning half's gains use nothing the held-out half knows. In `pass`
   mode a seed is known at its release and a sample is looked up at the end of its tick
   (`TICK` later): Stage 4's same-run pass, as if a verdict arrived within the run. Live,
   seeds are verdicts, which come after a run, so `pass` is an upper bound only; `strict` is
   what live seeding can reach.
3. **Time order.** Samples are taken by publish time; each is looked up with `as_of` its
   publish time (`pass`: plus `TICK`), so no seed or document-frequency count comes from its
   future. A sample a link makes reported becomes a seed in turn (if malicious and not
   held out).
4. **Decision.** The `campaign.*` findings are added to Stage 4's output for the sample and it
   is decided again (`correlate.decide`): the campaign pass. `code_medium` measures
   `campaign.code` as MEDIUM 3 instead of the LOW 1 it ships with.

The result is the report before and after (per half, per cell, M3 and M4), what each scope
gained (with the OSV-labelled share) and the links by family; held-out samples are never
listed (decision 0032).
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import tempfile
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final, Literal

from pydantic import Field

from kitsunox.core.models import Candidate, Change, Finding, Persisted, Severity
from kitsunox.ecosystems.npm.links import file_keys, release_keys, role_base
from kitsunox.evaluation.dataset import EvalDataset, EvalSample
from kitsunox.evaluation.funnel_eval import Decided, decide_row, outcome
from kitsunox.evaluation.labels import LabelSet
from kitsunox.evaluation.metrics import EvalReport, Outcome, evaluate, judge
from kitsunox.evaluation.redecide import UNSPLIT, Shift
from kitsunox.evaluation.split import HELD, MeasureSpec, render_halves
from kitsunox.evaluation.static_eval import EVAL_SALT, FunnelPredictor, StaticRules
from kitsunox.rules.campaign import RULES as CAMPAIGN_RULES
from kitsunox.stages.correlate import CorrelationContext, decide
from kitsunox.stages.links import (
    NEW_PACKAGE_DAYS,
    CampaignLink,
    FileKeys,
    Linker,
    LinkStore,
    ReleaseKeys,
    Seed,
)
from kitsunox.stages.static import Unavailable

Mode = Literal["strict", "pass"]
# A caught sample is a seed this long after its release: the tick that reports it, then a
# reviewer's verdict (analysis-4 §3).
SEED_LAG: Final = timedelta(hours=2)
# One hourly tick: in `pass` mode a sample is looked up at the end of its own.
TICK: Final = timedelta(hours=1)
CODE_RULE: Final = "campaign.code"


@dataclass(frozen=True, slots=True)
class SampleKeys:
    """What the store holds of one sample."""

    release: ReleaseKeys
    files: tuple[FileKeys, ...]
    base_missing: bool = False  # a previous release whose files the cache doesn't hold


def sample_keys(files: StaticRules, change: Change, sample: EvalSample) -> SampleKeys | None:
    """One sample's keys (see the module docstring); None without a publish time."""
    first = files.first_release(change, sample)
    release = release_keys(
        change,
        seen_at=change.new.publish.published_at or datetime.min,
        run_id=sample.run_id,
        first_release=first(change.new.ref.name) if first is not None else None,
    )
    if release is None:
        return None
    found: tuple[FileKeys, ...] = ()
    try:
        new, base = files.sample_files(change, sample)
    except Exception:
        files.note("links: files unreadable")
        return SampleKeys(release=release, files=())
    if not isinstance(new, Unavailable):
        known = None if isinstance(base, Unavailable) else role_base(change.previous, base)
        found = tuple(file_keys(change.new, new, known))
    missing = change.previous is not None and isinstance(base, Unavailable)
    return SampleKeys(release=release, files=found, base_missing=missing)


@dataclass(frozen=True, slots=True)
class Timed:
    """A sample in the replay's order."""

    key: str
    package: str
    version: str
    published: datetime
    malicious: bool


def replay_links(
    store: LinkStore,
    order: Sequence[Timed],
    seeds: Mapping[str, bool],
    reported_with: Callable[[str, tuple[CampaignLink, ...]], bool],
    *,
    mode: Mode = "strict",
    known: LabelSet | None = None,
) -> dict[str, tuple[CampaignLink, ...]]:
    """The links of each sample (by key) when the store is replayed in time order. `seeds`:
    the samples that are seeds without links (caught, malicious, not on their own OSV record
    alone); `reported_with`: whether a sample is reported with these links (one that is, and
    is malicious, becomes a seed in turn); `known`: the label set whose records (published by
    the lookup's `as_of`) keep a release from making a key generic, as Stage 4's run labels do."""
    lag = timedelta(0) if mode == "pass" else SEED_LAG
    look = TICK if mode == "pass" else timedelta(0)
    seeded: set[str] = set()
    for item in order:
        if seeds.get(item.key):
            store.add_seed(
                Seed(package=item.package, version=item.version, known_at=item.published + lag)
            )
            seeded.add(item.key)
    out: dict[str, tuple[CampaignLink, ...]] = {}

    def labelled(name: str, version: str, as_of: datetime) -> bool:
        return known is not None and bool(known.covering(name, version, as_of))

    # One linker for the replay (rebuilt when a sample becomes a seed). Only a release sharing
    # a key with some seed can link: the rest are skipped (`LinkStore.sharing`; the result is
    # the same), and the set grows with the seeds.
    linker = Linker(store, store.all_seeds(), labelled)
    sharing = store.sharing((i.package, i.version) for i in order if i.key in seeded)
    for item in sorted(order, key=lambda t: (t.published, t.key)):
        if (item.package, item.version) not in sharing:
            continue
        found = linker.links([(item.package, item.version)], item.published + look)
        links = found.get((item.package, item.version), ())
        if not links:
            continue
        out[item.key] = links
        if item.malicious and item.key not in seeded and reported_with(item.key, links):
            store.add_seed(
                Seed(package=item.package, version=item.version, known_at=item.published + lag)
            )
            seeded.add(item.key)
            sharing |= store.sharing([(item.package, item.version)])
            linker = Linker(store, store.all_seeds(), labelled)
    return out


def campaign_findings(
    links: tuple[CampaignLink, ...], candidate: Candidate, *, code_medium: bool = False
) -> tuple[Finding, ...]:
    """The `campaign.*` findings for these links (`code_medium`: `campaign.code` as MEDIUM 3)."""
    ctx = CorrelationContext(as_of=datetime.min, campaign=links)
    found = tuple(f for rule in CAMPAIGN_RULES for f in rule.evaluate_candidate(candidate, ctx))
    if not code_medium:
        return found
    return tuple(
        f.model_copy(update={"severity": Severity.MEDIUM, "weight": 3.0})
        if f.rule_id == CODE_RULE
        else f
        for f in found
    )


class LinkedPredictor:
    """`full` re-decided from the dump with each sample's `campaign.*` findings added to Stage
    4's output (`links`), as the campaign pass would."""

    def __init__(
        self,
        source: FunnelPredictor,
        links: Mapping[str, tuple[CampaignLink, ...]],
        *,
        code_medium: bool = False,
    ) -> None:
        self.source = source
        self.links = links
        self.code_medium = code_medium
        self.name = "links:full" + (" [campaign.code MEDIUM]" if code_medium else "")

    def forward(self, change: Change, sample: EvalSample) -> bool:
        return self.outcome(change, sample).forwarded

    def outcome(self, change: Change, sample: EvalSample) -> Outcome:
        row = self.source.rows.get(sample.key)
        if row is None:
            self.source.note("not in the dump (not forwarded)")
            return Outcome(forwarded=False)
        found = decide_row(row, Candidate(change=change), self.source.stage4_for(sample), EVAL_SALT)
        links = self.links.get(sample.key)
        if not links:
            return outcome(row, found, "full")
        return outcome(
            row,
            Decided(
                path=found.path,
                full=self._with(found.full, links),
                funnel=None if found.funnel is None else self._with(found.funnel, links),
            ),
            "full",
        )

    def _with(self, candidate: Candidate, links: tuple[CampaignLink, ...]) -> Candidate:
        findings = candidate.findings + campaign_findings(
            links, candidate, code_medium=self.code_medium
        )
        *earlier, last = candidate.history
        decided = decide(findings)
        last = last.model_copy(
            update={"forwarded": decided.forwarded, "flagged": decided.forwarded}
        )
        return candidate.model_copy(update={"findings": findings, "history": (*earlier, last)})


class LinkEvaluation(Persisted):
    """One `eval links` run: the report without and with the campaign findings, what each
    scope gained, links by family and scope, and the samples that changed (never held-out)."""

    dataset: str
    dataset_sha256: str
    mode: Mode
    code_medium: bool
    store: dict[str, int]
    before: EvalReport
    after: EvalReport
    shifts: dict[str, Shift]
    links: dict[str, dict[str, int]] = Field(
        default_factory=dict, description="scope -> family -> samples linked."
    )
    seeds: dict[str, int] = Field(default_factory=dict, description="scope -> seeds.")
    added: tuple[str, ...] = ()
    dropped: tuple[str, ...] = ()


# Bumped when what `sample_keys` records changes, so a cached key store is rebuilt. 2 (step 4
# review fixes): the name also hashes the key code itself (`keys_code`). 3 (fix loop F8, U9-4):
# a changed role file carries its previous release's keys (`PriorKeys`).
KEYS_VERSION: Final = 3
# The modules whose code decides a sample's keys: the role files and account keys, the
# sketch (tokens, `MIN_TOKENS`, `BINS`, `JACCARD`, normalisation), the endpoint keys and the
# store's `new_like`, and the code that turns a sample into keys (this module).
_KEY_MODULES: Final = (
    "kitsunox.ecosystems.npm.links",
    "kitsunox.util.sketch",
    "kitsunox.stages.links",
    "kitsunox.evaluation.links_eval",
)
# Samples whose base was missing that a cached store re-reads to see whether the cache now
# holds the base (then the store is rebuilt: their role files were all read as new).
BASE_CHECKS: Final = 20


def keys_code(modules: Sequence[str] = _KEY_MODULES) -> str:
    """The first 12 hex digits of the SHA-256 of the key code: `KEYS_VERSION`,
    `NEW_PACKAGE_DAYS` and the source text of `modules`. Any change to how keys are made,
    a constant included, names another cache."""
    digest = hashlib.sha256(f"{KEYS_VERSION}:{NEW_PACKAGE_DAYS}".encode())
    for name in modules:
        spec = importlib.util.find_spec(name)
        origin = spec.origin if spec is not None else None
        digest.update(name.encode() + b"\0")
        digest.update(Path(origin).read_bytes() if origin else b"")
    return digest.hexdigest()[:12]


def keys_cache_name(dataset_sha256: str) -> str:
    """The cached key store's file name: the dataset and the key code (`keys_code`, which
    covers `KEYS_VERSION` and `NEW_PACKAGE_DAYS`)."""
    return (
        f"links-keys-{dataset_sha256[:16]}-v{KEYS_VERSION}-{keys_code()}"
        f"-new{NEW_PACKAGE_DAYS}d.sqlite"
    )


def keyed_store(
    dataset: EvalDataset,
    changes: Mapping[str, Change],
    files: StaticRules,
    db: Path,
    cache: Path | None,
) -> list[Timed]:
    """Every sample's keys in a new store at `db` (no seeds), and the samples in it. Reading
    the files is most of an `eval links` run (~40 min for `baseline-1217`), so the store is
    copied to `cache`, with the samples beside it, and copied back from there next time."""
    listing = cache.with_suffix(".json") if cache is not None else None
    if cache is not None and listing is not None and cache.exists() and listing.exists():
        saved = json.loads(listing.read_text())
        if not _bases_now_cached(dataset, changes, files, saved.get("bases_missing", [])):
            shutil.copyfile(cache, db)
            return [
                Timed(
                    key=row["key"],
                    package=row["package"],
                    version=row["version"],
                    published=datetime.fromisoformat(row["published"]),
                    malicious=bool(row["malicious"]),
                )
                for row in saved["samples"]
            ]
        db.unlink(missing_ok=True)
    order: list[Timed] = []
    missing: list[str] = []
    with LinkStore(db) as store:
        for sample in dataset.samples:
            found = sample_keys(files, changes[sample.key], sample)
            if found is None:
                continue
            store.add_releases([found.release])
            store.add_files(found.files)
            if found.base_missing:
                missing.append(sample.key)
            order.append(
                Timed(
                    key=sample.key,
                    package=sample.ref.name,
                    version=sample.ref.version,
                    published=found.release.published_at,
                    malicious=sample.label == "malicious",
                )
            )
    if cache is not None and listing is not None:
        shutil.copyfile(db, cache)
        listing.write_text(
            json.dumps(
                {
                    "samples": [
                        {
                            "key": t.key,
                            "package": t.package,
                            "version": t.version,
                            "published": t.published.isoformat(),
                            "malicious": t.malicious,
                        }
                        for t in order
                    ],
                    "bases_missing": sorted(missing),
                }
            )
        )
    return order


def _bases_now_cached(
    dataset: EvalDataset, changes: Mapping[str, Change], files: StaticRules, keys: Sequence[str]
) -> bool:
    """Whether the cache now holds the base of one of the first `BASE_CHECKS` samples (by key)
    whose base was missing when the store was built: the cached keys read their role files
    as all new, so the store is stale."""
    by_key = {s.key: s for s in dataset.samples}
    for key in sorted(keys)[:BASE_CHECKS]:
        if key not in by_key or key not in changes:
            continue
        try:
            _, base = files.sample_files(changes[key], by_key[key])
        except Exception:
            files.note("links: files unreadable")
            continue
        if not isinstance(base, Unavailable):
            return True
    return False


def initial_seeds(
    order: Sequence[Timed],
    base: Mapping[str, tuple[bool, Outcome | None]],
    halves: Mapping[str, str],
) -> dict[str, bool]:
    """Which samples are seeds before any link: caught (`base`), malicious, not on their own
    OSV record alone, and not in the held-out half (review fix: a held-out seed linked
    tuning-half samples, so the tuning gains read what the held-out half knew). Unsplit
    samples seed."""
    seeds: dict[str, bool] = {}
    for item in order:
        caught, found_outcome = base[item.key]
        own_record_only = found_outcome is not None and found_outcome.self_known_only
        held = halves.get(item.key) == HELD
        seeds[item.key] = bool(caught and item.malicious and not own_record_only and not held)
    return seeds


def evaluate_links(
    dataset: EvalDataset,
    dataset_sha256: str,
    changes: Mapping[str, Change],
    source: FunnelPredictor,
    files: StaticRules,
    *,
    labels: Mapping[str, LabelSet],
    measures: MeasureSpec | None = None,
    mode: Mode = "strict",
    code_medium: bool = False,
    workers: int = 8,
    scratch: Path | None = None,
) -> LinkEvaluation:
    """`eval links` (see the module docstring). `scratch`: where the throwaway store goes,
    and the samples' keys are cached (`keyed_store`)."""
    before = judge(dataset, changes, source, workers=workers)
    base = {s.key: (r, o) for s, (r, o) in zip(dataset.samples, before, strict=True)}
    halves = measures.split.halves if measures is not None else {}
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        db = Path(tmp) / "links.sqlite"
        cache = None if scratch is None else scratch / keys_cache_name(dataset_sha256)
        order = keyed_store(dataset, changes, files, db, cache)
        seeds = initial_seeds(order, base, halves)
        store = LinkStore(db)
        by_key = {s.key: s for s in dataset.samples}

        def reported_with(key: str, links: tuple[CampaignLink, ...]) -> bool:
            if halves.get(key) == HELD:
                return False  # a held-out sample never seeds (`initial_seeds`)
            sample = by_key[key]
            one = LinkedPredictor(source, {key: links}, code_medium=code_medium)
            return one.outcome(changes[key], sample).forwarded

        known = next(iter(labels.values()), None)
        with store:
            links = replay_links(store, order, seeds, reported_with, mode=mode, known=known)
            counts = store.counts()
    linked = LinkedPredictor(source, links, code_medium=code_medium)
    after = judge(dataset, changes, linked, workers=workers)
    tallies: dict[str, Counter[str]] = {}
    family_counts: dict[str, Counter[str]] = {}
    seed_counts: Counter[str] = Counter()
    added: list[str] = []
    dropped: list[str] = []
    for sample, (was, _), (now, _) in zip(dataset.samples, before, after, strict=True):
        scope = f"{halves.get(sample.key) or UNSPLIT}/{sample.label}"
        seed_counts[scope] += seeds.get(sample.key, False)
        if sample.key in links:
            family_counts.setdefault(scope, Counter()).update(
                {link.family for link in links[sample.key]}
            )
        if was == now:
            continue
        tally = tallies.setdefault(scope, Counter())
        tally["dropped" if was else "added"] += 1
        for label_id, label_set in labels.items():
            tally[label_id] += bool(label_set.match(sample.ref.name, sample.ref.version))
        if halves.get(sample.key) != HELD:
            (dropped if was else added).append(sample.key)
    shifts = {
        scope: Shift(
            dropped=tally["dropped"],
            added=tally["added"],
            dropped_osv={i: tally[i] for i in labels} if tally["dropped"] else {},
            added_osv={i: tally[i] for i in labels} if tally["added"] else {},
        )
        for scope, tally in sorted(tallies.items())
    }
    return LinkEvaluation(
        dataset=dataset.name,
        dataset_sha256=dataset_sha256,
        mode=mode,
        code_medium=code_medium,
        store=counts,
        before=evaluate(
            dataset, dataset_sha256, changes, source, measures=measures, results=before
        ),
        after=evaluate(dataset, dataset_sha256, changes, linked, measures=measures, results=after),
        shifts=shifts,
        links={scope: dict(sorted(c.items())) for scope, c in sorted(family_counts.items())},
        seeds=dict(sorted(seed_counts.items())),
        added=tuple(sorted(added)),
        dropped=tuple(sorted(dropped)),
    )


def render_links(result: LinkEvaluation, *, show_held: bool) -> str:
    """Markdown: gains and links per scope (aggregates; the held-out half's rows only when
    `show_held`, a look), the samples gained (never held-out), the per-half measures."""

    def shown(scope: str) -> bool:
        return show_held or not scope.startswith(f"{HELD}/")

    label_ids = result.after.osv_labels or tuple(
        sorted({i for s in result.shifts.values() for i in s.added_osv})
    )
    rows = [
        f"Links over `{result.dataset}` (sha256 `{result.dataset_sha256[:12]}`), mode "
        f"`{result.mode}`, campaign.code {'MEDIUM' if result.code_medium else 'LOW'}; store "
        f"{result.store}",
        "",
        "| Scope | Seeds | Linked (account / code / endpoint) | Added | of them OSV-labelled "
        "| Dropped |",
        "|---|---|---|---|---|---|",
    ]
    scopes = sorted({*result.shifts, *result.links, *result.seeds})
    for scope in scopes:
        if not shown(scope):
            continue
        shift = result.shifts.get(scope, Shift())
        fam = result.links.get(scope, {})
        osv = ", ".join(f"{shift.added_osv.get(i, 0)} ({i})" for i in label_ids) or "-"
        rows.append(
            f"| {scope} | {result.seeds.get(scope, 0)} | {sum(fam.values())} "
            f"({fam.get('account', 0)} / {fam.get('code', 0)} / {fam.get('endpoint', 0)}) "
            f"| {shift.added} | {osv} | {shift.dropped} |"
        )
    if result.added:
        rows += ["", "Added (held-out samples are never listed):", ""]
        rows += [f"- {k}" for k in result.added]
    for title, report in (("Before", result.before), ("After", result.after)):
        halves = render_halves(report.halves, show_held=show_held)
        if halves:
            rows += ["", f"**{title}**", *halves]
    return "\n".join(rows) + "\n"


def scratch_dir(root: Path) -> Path:
    """Where the throwaway store goes: the data directory's `eval/tmp` (not the OS disk)."""
    path = root / "eval" / "tmp"
    os.makedirs(path, exist_ok=True)
    return path
