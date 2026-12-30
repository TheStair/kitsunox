"""Glue between the evaluation pieces and the data directory.

labels/<ecosystem>/<id>.json        LabelSet, one per `labels sync`
eval/external/<ecosystem>/<id>.json ExternalSampleSet (e.g. datadog-<commit>); its HTTP
                                    snapshot is in snapshots/<id>.json beside it
eval/malware/                       encrypted sample zips as distributed (own blob store)
eval/datasets/<ecosystem>/<name>.json
eval/datasets/<ecosystem>/<name>.split.json   its tuning / held-out split (`evaluation/split`)
eval/reports/<ecosystem>/<dataset>--<predictor>.json
eval/reports/<ecosystem>/<dataset>--<predictor>--<scope>.json   on some samples only
eval/reports/<ecosystem>/<dataset>--redecide--<digest>.json      `eval redecide`
eval/reports/<ecosystem>/<dataset>--full.samples.jsonl.zst   the `full` collector's dump, from
                                    which the `funnel*` predictors re-decide (`funnel_eval`)
"""

from __future__ import annotations

import re
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import httpx

from kitsunox.core.run import DataDir
from kitsunox.core.split import is_split
from kitsunox.core.store import RecordStore
from kitsunox.core.watchlist import Watchlist
from kitsunox.evaluation.confirmed import label_text_store
from kitsunox.evaluation.datadog import fetch_datadog
from kitsunox.evaluation.dataset import (
    EvalDataset,
    ExternalSampleSet,
    build_dataset,
    iter_run_changes,
    load_sample_changes,
)
from kitsunox.evaluation.funnel_eval import Variant, dump_path
from kitsunox.evaluation.labels import OSV_MAX_DOWNLOAD, LabelSet, fetch_label_set, label_store
from kitsunox.evaluation.links_eval import LinkEvaluation, Mode, evaluate_links, scratch_dir
from kitsunox.evaluation.metrics import PREDICTORS, EvalReport, Predictor, evaluate
from kitsunox.evaluation.redecide import Cuts, Redecision, redecide
from kitsunox.evaluation.split import (
    HELD,
    SPLIT_SUFFIX,
    DatasetSplit,
    Half,
    MeasureSpec,
    in_split,
    split_dataset,
)
from kitsunox.evaluation.static_eval import (
    FUNNEL_VARIANTS,
    CodeRules,
    Correlated,
    FullCollector,
    FunnelPredictor,
    Pipeline,
    PipelineWithCode,
    StaticAndMetadataRules,
    StaticRules,
    funnel_variant,
)
from kitsunox.stages.ingest import changes_file
from kitsunox.util.hashing import sha256_hex
from kitsunox.util.http import BlobStore, FetchMode, HttpFetcher, OfflineNetwork, Snapshot

_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def dataset_store(data: DataDir) -> RecordStore[EvalDataset]:
    return RecordStore(data.root / "eval" / "datasets", EvalDataset)


def report_store(data: DataDir) -> RecordStore[EvalReport]:
    return RecordStore(data.root / "eval" / "reports", EvalReport)


def split_store(data: DataDir) -> RecordStore[DatasetSplit]:
    """Splits sit next to their datasets, as `<dataset>.split.json`."""
    return RecordStore(data.root / "eval" / "datasets", DatasetSplit)


def redecision_store(data: DataDir) -> RecordStore[Redecision]:
    return RecordStore(data.root / "eval" / "reports", Redecision)


def external_store(data: DataDir) -> RecordStore[ExternalSampleSet]:
    return RecordStore(data.root / "eval" / "external", ExternalSampleSet)


def sync_datadog(
    data: DataDir,
    *,
    fetched_at: datetime,
    limits: dict[str, int | None],
    client: httpx.Client | None = None,
) -> tuple[ExternalSampleSet, Path, str]:
    """Import DataDog npm samples. Zips go to `eval/malware/` (still encrypted); the snapshot is
    saved next to the set so it can be rebuilt offline."""
    malware = data.root / "eval" / "malware"
    snapshot = Snapshot()
    fetcher = HttpFetcher(
        store=BlobStore(malware / "blobs"),
        snapshot=snapshot,
        mode=FetchMode.RECORD,
        immutable_index=malware / "http-immutable",
        client=client,
    )
    watchlist = _latest_watchlist(data, "npm")
    try:
        sample_set = fetch_datadog(
            fetcher, fetched_at=fetched_at, limits=limits, watchlist=watchlist
        )
    finally:
        fetcher.close()
    store = external_store(data)
    path, sha = store.save(sample_set.ecosystem, sample_set.id, sample_set)
    snapshot.save(path.parent / "snapshots" / f"{sample_set.id}.json")
    return sample_set, path, sha


def _latest_watchlist(data: DataDir, ecosystem: str) -> Watchlist | None:
    watchlist_id = data.watchlists.latest_id(ecosystem)
    return data.watchlists.load(ecosystem, watchlist_id) if watchlist_id else None


def _external_sets(data: DataDir, ecosystem: str) -> list[ExternalSampleSet]:
    directory = external_store(data).root / ecosystem
    if not directory.exists():
        return []
    ids = sorted(p.stem for p in directory.glob("*.json"))
    return [external_store(data).load(ecosystem, i) for i in ids]


def sync_labels(
    data: DataDir, *, ecosystem: str, fetched_at: datetime, client: httpx.Client | None = None
) -> tuple[LabelSet, Path, str]:
    """Download the OSV export and save the malware labels, and which records' text describes a
    behaviour (`confirmed.LabelText`). The raw zip is discarded."""
    with tempfile.TemporaryDirectory(prefix="kitsunox-labels-") as tmp:
        fetcher = HttpFetcher(
            store=BlobStore(Path(tmp)),
            snapshot=Snapshot(),
            mode=FetchMode.RECORD,
            client=client,
            max_bytes=OSV_MAX_DOWNLOAD,
        )
        try:
            labels, text = fetch_label_set(fetcher, ecosystem=ecosystem, fetched_at=fetched_at)
        finally:
            fetcher.close()
    path, sha = label_store(data).save(ecosystem, labels.id, labels)
    label_text_store(data).save(ecosystem, labels.id, text)
    return labels, path, sha


def make_dataset(
    data: DataDir,
    *,
    ecosystem: str,
    name: str,
    built_at: datetime,
    label_set_id: str | None = None,
    runs: list[str] | None = None,
    benign_per_stratum: int = 500,
    min_benign_age_days: int = 30,
) -> tuple[EvalDataset, Path, str]:
    """Join recorded runs (default: all of this ecosystem's runs) against a label set (default:
    the newest) and save the dataset."""
    if not _SAFE_NAME.fullmatch(name):
        raise ValueError(f"dataset name {name!r} must match {_SAFE_NAME.pattern}")
    if name.endswith(SPLIT_SUFFIX):
        raise ValueError(f"dataset name {name!r} must not end in {SPLIT_SUFFIX} (split files)")
    labels_id = label_set_id or label_store(data).latest_id(ecosystem)
    if labels_id is None:
        raise LookupError(f"no {ecosystem} label set; run `kitsunox labels sync` first")
    labels_sha = label_store(data).sha256(ecosystem, labels_id)
    labels = label_store(data).load(ecosystem, labels_id, sha256=labels_sha)
    runs_root = data.root / "runs"
    run_ids = runs if runs is not None else _runs_for(runs_root, ecosystem)
    dataset = build_dataset(
        iter_run_changes(runs_root, run_ids),
        labels,
        name=name,
        label_set_sha256=labels_sha,
        built_at=built_at,
        benign_per_stratum=benign_per_stratum,
        min_benign_age_days=min_benign_age_days,
        external=_external_sets(data, ecosystem),
    )
    path, sha = dataset_store(data).save(ecosystem, name, dataset)
    return dataset, path, sha


FILE_PREDICTORS = (
    StaticRules,
    StaticAndMetadataRules,
    Pipeline,
    CodeRules,
    PipelineWithCode,
    Correlated,
)
# Predictors that need the dataset: `full` collects its dump, the `funnel*` ones read it.
DATASET_PREDICTORS = (FullCollector.name, *FUNNEL_VARIANTS)
PREDICTOR_NAMES = (*PREDICTORS, *(p.name for p in FILE_PREDICTORS), *DATASET_PREDICTORS)


def full_dump(data: DataDir, ecosystem: str, dataset: str) -> Path:
    """Where dataset `dataset`'s `full` dump is written (`funnel_eval.dump_path`)."""
    return dump_path(report_store(data).root, ecosystem, dataset)


def make_predictor(
    data: DataDir, ecosystem: str, name: str, *, dataset: str | None = None
) -> Predictor:
    """Predictors by name. Stage 2 ones need the data directory to find package files; `full`
    and the `funnel*` ones also the dataset (`full` pins its label set and its samples'
    watchlists; the others read its dump: LookupError when there is none for this dataset)."""
    if name in PREDICTORS:
        return PREDICTORS[name]()
    for cls in FILE_PREDICTORS:
        if cls.name == name:
            return cls(data, _external_sets(data, ecosystem))
    if name not in DATASET_PREDICTORS:
        raise KeyError(name)
    if dataset is None:
        raise LookupError(f"predictor {name} needs the dataset")
    store = dataset_store(data)
    sha = store.sha256(ecosystem, dataset)
    if name == FullCollector.name:
        loaded = store.load(ecosystem, dataset, sha256=sha)
        return FullCollector(
            data,
            _external_sets(data, ecosystem),
            labels_id=loaded.label_set_id,
            runs=loaded.runs,
        )
    return FunnelPredictor(
        data, full_dump(data, ecosystem, dataset), funnel_variant(name), sha256=sha
    )


def make_split(data: DataDir, *, ecosystem: str, name: str) -> tuple[DatasetSplit, Path, str]:
    """Split dataset `name`'s third-party samples (`split.split_dataset`) and save the split
    next to it; the dataset itself is untouched."""
    store = dataset_store(data)
    sha = store.sha256(ecosystem, name)
    dataset = store.load(ecosystem, name, sha256=sha)
    changes = load_sample_changes(
        data.root / "runs",
        dataset.model_copy(update={"samples": tuple(s for s in dataset.samples if in_split(s))}),
        _external_sets(data, ecosystem),
    )
    split = split_dataset(dataset, sha, changes)
    path, split_sha = split_store(data).save(ecosystem, name + SPLIT_SUFFIX, split)
    return split, path, split_sha


def load_split(
    data: DataDir, ecosystem: str, name: str, dataset_sha256: str
) -> tuple[DatasetSplit, str] | None:
    """The dataset's split and its SHA-256, or None when it has none. A split made for another
    version of the dataset is refused (LookupError)."""
    store = split_store(data)
    if not store.path(ecosystem, name + SPLIT_SUFFIX).exists():
        return None
    sha = store.sha256(ecosystem, name + SPLIT_SUFFIX)
    split = store.load(ecosystem, name + SPLIT_SUFFIX, sha256=sha)
    if split.dataset_sha256 != dataset_sha256:
        raise LookupError(
            f"the split of {name} was made for another version of it; run `eval split` again"
        )
    return split, sha


@dataclass(frozen=True, slots=True)
class Selection:
    """The samples an evaluation runs on: all (`keys` None) or some, named by `scope` in the
    report's file name; `held`: how many of them are in the held-out half."""

    scope: str | None
    keys: frozenset[str] | None
    held: int


def select(
    data: DataDir,
    ecosystem: str,
    name: str,
    *,
    subset: Half | None = None,
    samples: frozenset[str] | None = None,
) -> Selection:
    """The samples of `--subset` (a half of the split) and `--samples-file` (keys), both
    when both are given. A key not in the dataset is refused (LookupError), as is a subset
    of a dataset with no split."""
    store = dataset_store(data)
    sha = store.sha256(ecosystem, name)
    dataset = store.load(ecosystem, name, sha256=sha)
    found = load_split(data, ecosystem, name, sha)
    split = found[0] if found else None
    keys: frozenset[str] = frozenset(s.key for s in dataset.samples)
    parts: list[str] = []
    if subset is not None:
        if split is None:
            raise LookupError(f"{name} has no split; run `eval split {name}` first")
        keys = split.keys(subset)
        parts.append(subset)
    if samples is not None:
        unknown = samples - {s.key for s in dataset.samples}
        if unknown:
            raise LookupError(f"{len(unknown)} sample keys not in {name}, e.g. {min(unknown)}")
        keys &= samples
        parts.append("samples-" + sha256_hex("\n".join(sorted(samples)).encode())[:12])
    held = len(keys & split.keys(HELD)) if split is not None else 0
    if not parts:
        return Selection(scope=None, keys=None, held=held)
    return Selection(scope=".".join(parts), keys=keys, held=held)


def label_sets(
    data: DataDir, ecosystem: str, dataset: EvalDataset, extra: str | None
) -> dict[str, LabelSet]:
    """The label sets M3 is measured under: the dataset's own (pinned by its SHA-256), then
    `extra` (an id in `labels/`), if given and different."""
    store = label_store(data)
    out = {
        dataset.label_set_id: store.load(
            ecosystem, dataset.label_set_id, sha256=dataset.label_set_sha256
        )
    }
    if extra is not None and extra not in out:
        out[extra] = store.load(ecosystem, extra)
    return out


def _measures(
    data: DataDir,
    ecosystem: str,
    dataset: EvalDataset,
    sha: str,
    osv_labels: str | None,
    inspected: frozenset[str],
) -> MeasureSpec | None:
    found = load_split(data, ecosystem, dataset.name, sha)
    if found is None:
        return None
    split, split_sha = found
    unknown = inspected - {s.key for s in dataset.samples}
    if unknown:
        raise LookupError(f"{len(unknown)} inspected keys not in {dataset.name}: {min(unknown)}")
    return MeasureSpec(
        split=split,
        split_sha256=split_sha,
        labels=label_sets(data, ecosystem, dataset, osv_labels),
        inspected=inspected,
    )


def run_eval(
    data: DataDir,
    *,
    ecosystem: str,
    dataset_name: str,
    predictor: Predictor,
    selection: Selection | None = None,
    osv_labels: str | None = None,
    inspected: frozenset[str] = frozenset(),
) -> EvalReport:
    """Score `predictor` on the dataset (or the `selection` of its samples) and save the
    report; the `full` collector also writes its dump (`full_dump`; on a selection, a dump of
    its own beside the dataset's, which it never replaces). With a split, the report gets the
    per-half measures (M3 under the dataset's label set and `osv_labels`)."""
    store = dataset_store(data)
    sha = store.sha256(ecosystem, dataset_name)
    dataset = store.load(ecosystem, dataset_name, sha256=sha)
    measures = _measures(data, ecosystem, dataset, sha, osv_labels, inspected)
    scope = selection.scope if selection is not None else None
    if selection is not None and selection.keys is not None:
        keys = selection.keys
        dataset = dataset.model_copy(
            update={"samples": tuple(s for s in dataset.samples if s.key in keys)}
        )
    changes = load_sample_changes(data.root / "runs", dataset, _external_sets(data, ecosystem))
    report = evaluate(dataset, sha, changes, predictor, measures=measures)
    report = report.model_copy(update={"scope": scope})
    suffix = f"--{scope}" if scope else ""
    report_store(data).save(ecosystem, f"{dataset_name}--{predictor.name}{suffix}", report)
    if isinstance(predictor, FullCollector):
        dump_name = f"{dataset_name}--{scope}" if scope else dataset_name
        predictor.write(full_dump(data, ecosystem, dump_name), dataset_name, sha)
    return report


def run_redecide(
    data: DataDir,
    *,
    ecosystem: str,
    dataset_name: str,
    cuts: Cuts,
    variant: Variant = "full",
    osv_labels: str | None = None,
    inspected: frozenset[str] = frozenset(),
) -> tuple[Redecision, Path]:
    """Re-decide the dataset's `full` dump without and with `cuts` (`redecide.redecide`) and
    save the result."""
    store = dataset_store(data)
    sha = store.sha256(ecosystem, dataset_name)
    dataset = store.load(ecosystem, dataset_name, sha256=sha)
    measures = _measures(data, ecosystem, dataset, sha, osv_labels, inspected)
    labels: Mapping[str, LabelSet] = (
        measures.labels if measures else label_sets(data, ecosystem, dataset, osv_labels)
    )
    source = FunnelPredictor(data, full_dump(data, ecosystem, dataset_name), "full", sha256=sha)
    changes = load_sample_changes(data.root / "runs", dataset, _external_sets(data, ecosystem))
    result = redecide(
        dataset, sha, changes, source, cuts, labels=labels, measures=measures, variant=variant
    )
    path, _ = redecision_store(data).save(
        ecosystem, f"{dataset_name}--redecide--{result.digest}", result
    )
    return result, path


def links_store(data: DataDir) -> RecordStore[LinkEvaluation]:
    return RecordStore(data.root / "eval" / "reports", LinkEvaluation)


def run_links(
    data: DataDir,
    *,
    ecosystem: str,
    dataset_name: str,
    mode: Mode = "strict",
    code_medium: bool = False,
    osv_labels: str | None = None,
    inspected: frozenset[str] = frozenset(),
) -> tuple[LinkEvaluation, Path]:
    """Replay the link store over the dataset in time order and re-decide its `full` dump with
    the `campaign.*` findings (`links_eval.evaluate_links`, step 4 W23); save the result.
    Files come from the evaluation's caches only: the tarball fetcher is offline."""
    store = dataset_store(data)
    sha = store.sha256(ecosystem, dataset_name)
    dataset = store.load(ecosystem, dataset_name, sha256=sha)
    measures = _measures(data, ecosystem, dataset, sha, osv_labels, inspected)
    labels: Mapping[str, LabelSet] = (
        measures.labels if measures else label_sets(data, ecosystem, dataset, osv_labels)
    )
    external = _external_sets(data, ecosystem)
    source = FunnelPredictor(data, full_dump(data, ecosystem, dataset_name), "full", sha256=sha)
    files = StaticRules(data, external, client=OfflineNetwork().client())
    changes = load_sample_changes(data.root / "runs", dataset, external)
    try:
        result = evaluate_links(
            dataset,
            sha,
            changes,
            source,
            files,
            labels=labels,
            measures=measures,
            mode=mode,
            code_medium=code_medium,
            scratch=scratch_dir(data.root),
        )
    finally:
        files.cache.close()
        files.capabilities.close()
    suffix = f"{mode}{'-code-medium' if code_medium else ''}"
    path, _ = links_store(data).save(ecosystem, f"{dataset_name}--links--{suffix}", result)
    return result, path


def _runs_for(runs_root: Path, ecosystem: str) -> list[str]:
    if not runs_root.exists():
        return []
    return sorted(
        p.name
        for p in runs_root.iterdir()
        if p.name.endswith(f"-{ecosystem}") and changes_file(p).exists() and not is_split(p)
    )
