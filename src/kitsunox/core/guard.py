"""Per-package guards: no exception from one package's content fails a stage (2026-12-24).

Every stage reads untrusted bytes: manifests, files, the code in them. A reader that raises on
some input (`RecursionError` on a deep tree, `ValueError` on a 5,000-digit number, a cap that
gives up) used to propagate out of a worker's `pool.map` and fail the stage for the whole run,
on every retry of it: one crafted package blinded the pipeline to an hour of releases (the
2026-12-21 surrogate incident, and the review of #6 and #8: R6-1, R8-1). The runners now call
each piece of content analysis through `guarded` (a rule over one version, a file rule over one
content, a version's whole reading): an exception becomes that package's finding, `<stage>.
unanalysed`, MEDIUM 3, which passes every funnel gate and reports. A part we could not read is
never counted as clean: a crash an attacker can cause is itself a reason to look.

Not caught: `KeyboardInterrupt` and `SystemExit` (`Exception` only), a full disk
(`DiskSpaceError`: never one package's failure) and network failures (`FetchError`: retried,
never skipped, decision 0009). `PASS_THROUGH` lists them.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity
from kitsunox.util.disk import DiskSpaceError
from kitsunox.util.http import FetchError

UNANALYSED_VERSION: Final = 1
UNANALYSED_WEIGHT: Final = 3.0
UNANALYSED_TITLE: Final = "Part of the package could not be analysed"
MAX_ERROR_CHARS: Final = 200
# The rule id of each stage's finding.
METADATA_UNANALYSED: Final = "metadata.unanalysed"  # Stage 1
STATIC_UNANALYSED: Final = "static.unanalysed"  # Stage 2
CODE_UNANALYSED: Final = "code.unanalysed"  # Stage 3
CORRELATE_UNANALYSED: Final = "correlate.unanalysed"  # Stage 4
UNANALYSED_IDS: Final = frozenset(
    {METADATA_UNANALYSED, STATIC_UNANALYSED, CODE_UNANALYSED, CORRELATE_UNANALYSED}
)
PASS_THROUGH: Final = (DiskSpaceError, FetchError)
NOT_CLEAN_NOTE: Final = (
    " What could not be read is not counted as clean: input that makes the analysis fail or"
    " give up is a reason to look."
)


def error_text(exc: BaseException) -> str:
    """`exc` as a short line: its type and message."""
    message = str(exc)
    text = f"{type(exc).__name__}: {message}" if message else type(exc).__name__
    return text[:MAX_ERROR_CHARS]


def unanalysed(
    rule_id: str,
    what: str,
    why: str,
    *,
    path: str | None = None,
    severity: Severity = Severity.MEDIUM,
    note: str = "",
) -> Finding:
    """The finding for a part of a package that could not be analysed: `what` (a rule, a
    file, the version's files) and `why` (`error_text`, or the cap it reached)."""
    evidence = (Evidence(kind=EvidenceKind.FILE_SPAN, path=path, snippet=why),) if path else ()
    return Finding(
        rule_id=rule_id,
        rule_version=UNANALYSED_VERSION,
        severity=severity,
        weight=UNANALYSED_WEIGHT if severity is not Severity.LOW else 1.0,
        title=UNANALYSED_TITLE,
        explanation=f"{what} could not be analysed ({why}).{NOT_CLEAN_NOTE}{note}",
        evidence=evidence,
    )


def guarded(rule_id: str, what: str, call: Callable[[], Iterable[Finding]]) -> tuple[Finding, ...]:
    """`call()`'s findings, or, when it raises, the `unanalysed` finding for `what`."""
    try:
        return tuple(call())
    except PASS_THROUGH:
        raise
    except Exception as exc:  # one package's content must not fail the stage
        return (unanalysed(rule_id, what, error_text(exc)),)
