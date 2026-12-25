"""Stage 3 rule over network data that runs as code (step 4 W20c).

`lang.taint.remote_evals` follows the value of each call that reaches the network (`fetch`,
`axios`, `got`, an HTTP client's `get`, ... and the callbacks given the response) through the
file with `lang.flow`'s value follower, to what runs a string as code (`eval`, `Function`,
`vm`'s runners, `new vm.Script`, `_compile`), or to a file write whose path the file then
loads (`require(p)` after `writeFile(p, data)`). `code.remote-eval` reports such a flow: the
code that runs is downloaded when the package runs, so neither the tarball nor its
repository holds it. `snore-log@2.0.3` (DataDog) builds its logger by `axios.get(...)` from a
`vercel.app` host and `eval(response.data)`. Ecosystem-agnostic.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity
from kitsunox.core.rules import BaseRule
from kitsunox.stages.ast import CodeChange, PathRemoteEval, Profile
from kitsunox.util.shipped import non_executing

MAX_SHOWN: Final = 2


def key(item: PathRemoteEval) -> tuple[str, str, str]:
    """What tells two flows apart across versions: the form, the sink and its code."""
    return item.flow.form, item.flow.sink, item.flow.snippet


def _places(profile: Profile | None) -> set[tuple[str, int]]:
    return {(r.path, r.flow.line) for r in profile.remote_evals} if profile else set()


class RemoteEval(BaseRule):
    """Network data reaches code that runs it (module docstring). New packages count; on an
    update, only a flow (its form, sink and the sink's code) the previous version's code
    didn't have. Files that only hold documentation, tests or examples count only when the
    version's install or load code reads them. Step 4 W20c; measurements in
    `docs/stages/ast.md`.

    LOW, weight 1 (outside `core.scoring.GENERIC_LOW`): the brief's MEDIUM only within one
    review item a day, and the offline replay of four step-3 runs added one (6 a day): a
    proxy's rule loader that downloads a rule file and `require`s it, the shape itself.

    v2 (2026-12-25, extractor v30): `eval` is the global one only (`eval`, an indirect `(0,
    eval)`, `globalThis.eval`/`window.eval`/`global["eval"]`, a name given one of those);
    a method named `eval` on another object is no sink (a Redis client's `this.eval(<Lua>)`
    in `@rtpackx/dsh-cluster-mesh@0.2.0`, an expression library's `Rn.eval(expr)` in
    `@lionlang/factory@0.2.0`, both benign LOW in the fix loop's replay). `Function`, `vm`'s
    runners, `new vm.Script` and `_compile` count by name as before. A URL's query
    parameters (`url.searchParams.get(...)`, `new URLSearchParams(...).get(...)`) are no
    network request. Extractor v31 (review of v30): the global object is also a name the
    file gives it (`const g = globalThis; g.eval(t)`, `(function (g) {...})(window)`), a
    chain or a choice of its names (`window.top.eval`, `parent.eval`, `(typeof window < "u" ?
    window : global).eval`) and an object holding the global `eval` (`{ eval }`); each was
    a sink in v1 and v30 had lost it."""

    id = "code.remote-eval"
    version = 2
    severity = Severity.LOW
    weight = 1.0
    title = "Runs code it downloads"

    def evaluate_code(self, change: CodeChange) -> Sequence[Finding]:
        seen = {key(r) for r in change.before.remote_evals} if change.before else set()
        running = _places(change.load) | _places(change.install)
        found = [
            item
            for item in change.after.remote_evals
            if key(item) not in seen
            and (not non_executing(item.path) or (item.path, item.flow.line) in running)
        ]
        if not found:
            return ()
        first = found[0].flow
        how = (
            f"hands it to `{first.sink}`, which runs it as code"
            if first.form == "eval"
            else f"writes it to a file that the same code then loads with `{first.sink}`"
        )
        return (
            self.finding(
                "This version's code takes what a network request returns and " + how + ": "
                "the code that runs is downloaded when the package runs, so neither the "
                "tarball nor its repository holds it.",
                *(
                    evidence
                    for item in found[:MAX_SHOWN]
                    for evidence in (
                        Evidence(
                            kind=EvidenceKind.FILE_SPAN,
                            path=item.path,
                            line_start=item.flow.source_line,
                            line_end=item.flow.source_line,
                            snippet=f"[request] {item.flow.source_snippet}",
                        ),
                        Evidence(
                            kind=EvidenceKind.FILE_SPAN,
                            path=item.path,
                            line_start=item.flow.line,
                            line_end=item.flow.line,
                            snippet=f"[{item.flow.sink}"
                            f"{', at load' if item.flow.at_load else ''}] {item.flow.snippet}",
                        ),
                    )
                ),
            ),
        )


RULES: Final = (RemoteEval(),)
