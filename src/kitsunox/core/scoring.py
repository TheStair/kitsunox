"""Scoring: how a version's findings add up to a number, and which findings report a version on
their own. Stage 4 decides with these (`stages/correlate.py` re-exports them), the report shows
how the number was reached, and the evaluation reads the same constants.

- **Score:** each rule counts once, at its largest weight (Stage 2 reports one finding per
  file, and twenty matching files are not twenty signals); INFO counts nothing. Rules with a
  finding above LOW count in full. Rules whose findings are all LOW count in full too, except
  the generic Stage 2 file rules (`GENERIC_LOW`), which together add at most
  `GENERIC_LOW_CAP` (decision 0028):

      score = sum(rules with a finding above LOW)
            + min(sum(LOW-only rules in GENERIC_LOW), GENERIC_LOW_CAP)
            + sum(other LOW-only rules)

  That is the `"0028"` value of `LOW_ONLY_MODE`, the one switched on. Two others are built and
  measured for the owner (step 4 W14), not switched: `"J"` caps every LOW-only rule together
  at `GENERIC_LOW_CAP` (stage versions 7-28), and `"K2"` does so unless at least
  `K2_ACCOUNT_SIGNALS` of the account rules (`ACCOUNT_RULES`) fired, when it is `"0028"`.
  Neither ever scores above `"0028"`.

- **Severe:** a finding at `REPORT_SEVERITY` or above reports a version on its own, unless its
  rule is in `WEAK_ALONE` and the finding is below HIGH.

Every term is a named rule, so the number can always be explained.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Final, Literal

from kitsunox.core.models import Finding, Severity

SEVERITY_ORDER: Final = tuple(Severity)
REPORT_SEVERITY: Final = Severity.MEDIUM
# Measured on `day1`: LOW findings of Stages 1-3 summing to 3, 4 or 5 added 0.6, 0.2 and 0
# points of recall on malicious updates for 2.0, 0.8 and 0.4 points of benign updates reported;
# at 6 they add neither. Below 6, routine LOWs (process-exec + network + npm-publish) add up.
REPORT_SCORE: Final = 6.0
# Stage 2's generic file rules. A large release matches most of them at once, many in CHANGELOGs
# and tests: such LOW-only versions were 165 of the 1,078 unreviewed live-queue versions still
# reported on 2026-10-30. Their LOW findings together add at most `GENERIC_LOW_CAP`, so they
# alone never reach `REPORT_SCORE`; a weak MEDIUM (`WEAK_ALONE`, 3) with them still reaches 6.
# On `vm-day1` the cap (then on every LOW-only rule) cost no malicious sample (2,496 kept) and
# dropped 2 of 20 benign.
# From stage version 7 to 28 the cap covered every LOW-only rule, so a takeover's metadata
# signals (an unfamiliar publisher, an added maintainer, a revived package, a dropped
# `gitHead`, an added dependency) could never report together. Capping only these seven adds
# 19 reports and removes none on the 13 live runs of 2026-12-17; removing the cap adds 86,
# mostly regex noise; a cap of 2 on every LOW-only rule lost 93 `vm-day1` malicious samples
# (decision 0028).
GENERIC_LOW: Final = frozenset(
    {
        "static.process-exec",
        "static.network",
        "static.dynamic-code",
        "static.env-harvest",
        "static.npm-publish",
        "static.sensitive-path",
        "static.encoded-blob",
        # Step 4 W3: a NUL byte in a source file's first 8 KB is odd, not an attack by itself.
        "static.nul-in-source",
        # Decision 0039 addendum: the browser-credential decryptor's LOW is Stage 2's demotion
        # ("not new", documentation, tests), as `static.sensitive-path`'s; its MEDIUM counts in
        # full. Outside the cap the LOW took `@infinyt/1remote@3.0.81`'s LOW-only 5 to 6.
        "static.browser-credential-decrypt",
    }
)
GENERIC_LOW_CAP: Final = 3.0
# Which LOW-only rules share the cap (owner question 2 of step 4, W14). Decision 0028 stays,
# as the owner asked in step 3: `"0028"`, only `GENERIC_LOW`. The two alternatives are built
# so they can be measured (`eval redecide --low-only-mode`, replays) and switched with this
# one constant, never by default:
# - `"J"`: every LOW-only rule shares the cap, as stage versions 7-28 did. LOW findings alone
#   never report.
# - `"K2"`: as `"J"`, unless at least `K2_ACCOUNT_SIGNALS` account rules fired (any finding
#   above INFO), when it is `"0028"`: a takeover's metadata signals together still report,
#   other LOW-only sums don't.
# Measured on the 24-run window, the offline replay and DataDog: decision 0028
# addendum.
LowOnlyMode = Literal["0028", "J", "K2"]
LOW_ONLY_MODES: Final[tuple[LowOnlyMode, ...]] = ("0028", "J", "K2")
LOW_ONLY_MODE: Final[LowOnlyMode] = "0028"
# Who publishes, and how: the signals of an account takeover (decision 0028's shape).
ACCOUNT_RULES: Final = frozenset(
    {
        "npm.publisher.unfamiliar",
        "npm.maintainer.added",
        "npm.dormant-revived",
        "npm.provenance.githead-dropped",
        "npm.publish-method.downgrade",
    }
)
K2_ACCOUNT_SIGNALS: Final = 2
# MEDIUM findings that don't report a version on their own, only through the score or beside
# another MEDIUM:
# - an unwatched package published by hand after CI releases (242 versions in two live days,
#   almost all a maintainer's own manual publish; 0 malicious `vm-day1` samples reported by it
#   alone);
# - (2026-11-01) code that gains capabilities, and a webhook URL with a placeholder id: 60 and 3
#   of the 888 live benign verdicts still reported were carried by one of them alone; no
#   malicious or inconclusive verdict, and no `vm-day1` malicious sample, is.
WEAK_ALONE: Final = frozenset(
    {"npm.publish-method.downgrade", "code.capability-gained", "static.webhook-placeholder"}
)


def at_least(severity: Severity, threshold: Severity) -> bool:
    """Whether `severity` is `threshold` or above (`SEVERITY_ORDER`)."""
    return SEVERITY_ORDER.index(severity) >= SEVERITY_ORDER.index(threshold)


def caps_every_low(rules: Iterable[str], mode: LowOnlyMode) -> bool:
    """Whether every LOW-only rule shares `GENERIC_LOW_CAP` for a version whose rules (those
    with a finding above INFO) are `rules`: always under `"J"`, never under `"0028"`, and under
    `"K2"` when fewer than `K2_ACCOUNT_SIGNALS` of them are `ACCOUNT_RULES`."""
    if mode == "0028":
        return False
    if mode == "J":
        return True
    return len(ACCOUNT_RULES.intersection(rules)) < K2_ACCOUNT_SIGNALS


def combine(terms: Iterable[tuple[str, bool, float]], *, mode: LowOnlyMode | None = None) -> float:
    """The score of per-rule terms: `(rule id, whether all its findings are LOW, its largest
    weight)`, one per rule, INFO-only rules left out. `score` builds them from findings; the
    report rebuilds the number from its own terms with it. `mode` is which LOW-only rules share
    the cap (`LOW_ONLY_MODE` when None)."""
    listed = list(terms)
    every = caps_every_low((rule for rule, _, _ in listed), mode or LOW_ONLY_MODE)
    above_low: list[float] = []
    generic_low: list[float] = []
    other_low: list[float] = []
    for rule, low_only, weight in listed:
        if not low_only:
            above_low.append(weight)
        elif every or rule in GENERIC_LOW:
            generic_low.append(weight)
        else:
            other_low.append(weight)
    return sum(above_low) + min(sum(generic_low), GENERIC_LOW_CAP) + sum(other_low)


def score(findings: Iterable[Finding], *, mode: LowOnlyMode | None = None) -> float:
    """Each rule once, at its largest weight; INFO findings count nothing; the generic LOW-only
    rules (`GENERIC_LOW`) together count at most `GENERIC_LOW_CAP` (under `mode`, or
    `LOW_ONLY_MODE`, possibly every LOW-only rule; see `combine`)."""
    weights: dict[str, float] = {}
    above_low: set[str] = set()
    for f in findings:
        if f.severity == Severity.INFO:
            continue
        weights[f.rule_id] = max(weights.get(f.rule_id, 0.0), f.weight)
        if f.severity != Severity.LOW:
            above_low.add(f.rule_id)
    return combine(
        ((rule, rule not in above_low, weight) for rule, weight in weights.items()), mode=mode
    )


def _severe(finding: Finding) -> bool:
    """Whether this finding reports its version on its own."""
    if not at_least(finding.severity, REPORT_SEVERITY):
        return False
    return finding.rule_id not in WEAK_ALONE or at_least(finding.severity, Severity.HIGH)
