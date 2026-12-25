"""Records passed between pipeline stages.

All models are frozen: a stage that wants to add information returns a new instance. Fields that
hold fetched content (manifests, snippets) are untrusted data and must never be interpreted.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, ClassVar, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from kitsunox.util.schema import require_schema_version
from kitsunox.util.text import scrub_surrogates


class Record(BaseModel):
    """Base for all inter-stage records: immutable, and strict about unknown fields."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class Persisted(Record):
    """A record written to disk on its own (one file, or one JSON line). `load_json` refuses
    data written with another schema version. On an incompatible change, bump both
    `SCHEMA_VERSION` and the `schema_version` default in the subclass."""

    SCHEMA_VERSION: ClassVar[int] = 1
    schema_version: int = 1

    @model_validator(mode="after")
    def _check_schema_version(self) -> Self:
        if self.schema_version != self.SCHEMA_VERSION:
            raise ValueError(
                f"schema_version {self.schema_version} != {self.SCHEMA_VERSION} for "
                f"{type(self).__name__}"
            )
        return self

    @classmethod
    def load_json(cls, data: str | bytes) -> Self:
        require_schema_version(data, cls.SCHEMA_VERSION, cls.__name__)
        return cls.model_validate_json(data)


class PackageVersionRef(Record):
    """Identifies one published release."""

    ecosystem: str
    name: str
    version: str

    def __str__(self) -> str:
        return f"{self.ecosystem}:{self.name}@{self.version}"


class Window(Record):
    """Half-open publish-time window `(start, end]` that defines "recent" for a run."""

    start: datetime
    end: datetime

    @model_validator(mode="after")
    def _check_order(self) -> Window:
        if self.start.tzinfo is None or self.end.tzinfo is None:
            raise ValueError("window bounds must be timezone-aware")
        if self.start >= self.end:
            raise ValueError("window start must be before end")
        return self

    def contains(self, moment: datetime) -> bool:
        return self.start < moment <= self.end


class PublishInfo(Record):
    """How a version reached the registry. Used for publish-method and account signals."""

    published_at: datetime | None = None
    publisher: str | None = None
    trusted_publisher: str | None = Field(
        default=None, description="Trusted-publishing (OIDC) provider id, if used."
    )
    approver: str | None = Field(default=None, description="Staged-publish approver, if any.")
    has_provenance: bool = False
    git_head: str | None = None
    maintainers: tuple[str, ...] = ()


class ArtifactRef(Record):
    """Where to download a version's published artifact, and how to verify it."""

    url: str
    integrity: str | None = Field(default=None, description="SRI string, e.g. 'sha512-...'.")
    shasum: str | None = Field(default=None, description="Legacy SHA-1 hex digest.")
    file_count: int | None = None
    unpacked_size: int | None = None


class VersionSnapshot(Record):
    """Everything Stage 0 knows about one version, without downloading its artifact."""

    ref: PackageVersionRef
    publish: PublishInfo
    manifest: dict[str, Any] = Field(description="Version manifest as published (untrusted).")
    artifact: ArtifactRef | None = None


class Popularity(Record):
    """How widely used a package is, and whether it clears the run's popularity cutoff."""

    source: str = Field(description="Where the numbers came from, e.g. 'watchlist:<id>'.")
    downloads: int | None = Field(description="Downloads over `period_days`; None if unknown.")
    period_days: int
    watched: bool = Field(
        description="Meets the popularity cutoff: tarball stages see this change even when "
        "Stage 1 finds nothing."
    )


class Change(Persisted):
    """Unit of work produced by Stage 0: one new version, plus the version it should be diffed
    against. `previous is None` means a brand-new package (threat-model shape B)."""

    new: VersionSnapshot
    previous: VersionSnapshot | None = None
    repository_url: str | None = None
    feed_seq: int | None = Field(default=None, description="Change-feed sequence it came from.")
    popularity: Popularity | None = Field(
        default=None, description="None when not fetched (new packages, or the lookup failed)."
    )

    @property
    def is_new_package(self) -> bool:
        return self.previous is None

    @property
    def sort_key(self) -> tuple[str, str, str]:
        ref = self.new.ref
        return (ref.ecosystem, ref.name, ref.version)


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EvidenceKind(StrEnum):
    FILE_SPAN = "file-span"
    MANIFEST_FIELD = "manifest-field"
    METADATA = "metadata"


class Evidence(Record):
    """Proof for a finding. `snippet`, `before` and `after` are untrusted and must be escaped
    by any renderer."""

    kind: EvidenceKind
    path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    snippet: str | None = None
    before: str | None = None
    after: str | None = None

    @field_validator("path", "snippet", "before", "after")
    @classmethod
    def _encodable(cls, value: str | None) -> str | None:
        """Lone surrogates written out as escapes (`util.text.scrub_surrogates`), so evidence
        quoting untrusted text can always be stored."""
        return None if value is None else scrub_surrogates(value)


class Finding(Record):
    """One rule firing on one change."""

    rule_id: str
    rule_version: int
    severity: Severity
    weight: float
    title: str
    explanation: str
    evidence: tuple[Evidence, ...] = ()

    @field_validator("title", "explanation")
    @classmethod
    def _encodable(cls, value: str) -> str:
        return scrub_surrogates(value)


# How a version entered Stage 4 (`StageDecision.entered`, `stages/funnel.stage4_entry`).
Entered = Literal["gates", "git-dependency", "follow-on", "audit"]
# How enforce mode would reach a report (`StageDecision.via`, `stages/funnel.report_via`): the
# funnel's gates (or a git dependency), the follow-on pass, or an audit draw of a drop.
Via = Literal["funnel", "follow-on", "audit"]


def _unset(value: object) -> bool:
    return value is None


class StageDecision(Record):
    """What one stage decided about a candidate, kept so per-stage metrics can be computed.

    `forwarded` means "passed this stage's gate": Stage 1 routed the version on (gate 1, its
    batch siblings included), Stages 2 and 3 passed their funnel gates (since step 3's shadow
    funnel, decision 0030; before, it was the same as `flagged`), and Stage 4 reported it.
    `flagged` says whether the stage's own findings reached MEDIUM (Stage 1: its metadata
    rules'; Stage 4: whether it reported the version). The funnel fields are None on decisions
    written before them and are then left out on disk, so old files read the same and new ones
    stay compact; read `is_flagged()`, which falls back to the old meaning. `entered`, `via`,
    `compare` and `would_compare` are Stage 4's only."""

    stage: str
    forwarded: bool
    reason: str
    code: str | None = Field(
        default=None,
        exclude_if=_unset,
        description="The funnel's code, `<gate>:<pass|drop|exit>:<code>[:<stratum>]` "
        "(`stages/funnel.py` writes and parses it).",
    )
    flagged: bool | None = Field(
        default=None,
        exclude_if=_unset,
        description="This stage's findings reach MEDIUM (Stage 4: reported). None: written "
        "before the field.",
    )
    score: float | None = Field(
        default=None,
        exclude_if=_unset,
        description="The score of the findings so far: Stage 4's score, and on a gate's "
        "decision (Stages 1-3) the score the gate saw.",
    )
    audit: float | None = Field(
        default=None,
        exclude_if=_unset,
        description="The audit rate (pi) when an audit draw carried this dropped version on.",
    )
    entered: Entered | None = Field(
        default=None, exclude_if=_unset, description="Stage 4 only: how the version entered it."
    )
    via: Via | None = Field(
        default=None,
        exclude_if=_unset,
        description="Stage 4 only, on a reported version: how enforce mode would report it "
        "(`audit`: only through an audit draw of a dropped version, if at all).",
    )
    compare: str | None = Field(
        default=None,
        exclude_if=_unset,
        description="Stage 4 only: the repository comparison's outcome for a version it wanted "
        "compared: `ok`, `none:<reason>`, `over-budget` or `network`.",
    )
    would_compare: bool | None = Field(
        default=None,
        exclude_if=_unset,
        description="Stage 4 only: enforce mode would compare it with its repository.",
    )

    def is_flagged(self) -> bool:
        """`flagged`, or for a decision written before the field, what `forwarded` meant
        then: Stage 1 forwarded on a MEDIUM rule finding (a `rules:` reason; its other routes
        are not flags), any other stage forwarded."""
        if self.flagged is not None:
            return self.flagged
        return self.forwarded and (self.stage != "triage" or self.reason.startswith("rules:"))


class Candidate(Record):
    """A change moving through the pipeline with the findings accumulated so far."""

    change: Change
    findings: tuple[Finding, ...] = ()
    history: tuple[StageDecision, ...] = ()

    @property
    def score(self) -> float:
        return sum(f.weight for f in self.findings)


class PackageBatch(Persisted):
    """Stage 1 → Stage 2 handoff: every version of one package from one run, analysed together.

    Bursty packages publish dozens of versions an hour (233 in a day for one package on
    2026-10-27). Analysing only the newest version would hide a malicious version that is
    reverted within the burst, so Stage 2 instead analyses every *distinct file content* that
    appears in any version here but not in `base`, once, and attributes each finding to the
    first version that contained it. Cost scales with distinct contents, not with versions.
    """

    ecosystem: str
    name: str
    base: VersionSnapshot | None = Field(
        description="What the earliest version was diffed against; None for a new package."
    )
    versions: tuple[Candidate, ...] = Field(description="Oldest first, by publish time.")

    @property
    def forwarded(self) -> bool:
        return any(c.history and c.history[-1].forwarded for c in self.versions)
