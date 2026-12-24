"""Stage 3 rule `code.unanalysed`: a code file Stage 3 could not read whole (fix loop F1,
2026-12-24; `core.guard`).

The extractor gives up on a file only for input no ordinary package ships: the analysis raised
(a reader's bug on crafted input: the run is never failed for it, `stages.ast.CapabilityCache`),
the tree nests deeper than tree-sitter's queries follow (`lang.cursor.MAX_QUERY_DEPTH`), or
its folds would build more than `lang.fold.MAX_FOLD_WORK` characters (twice the file's size at
least). Such a file was read as having no capabilities, which is exactly what an attacker who
found the limit wants. Now it is a finding:

- MEDIUM 3 for a file that is new or changed (its path's SHA-256 differs from the previous
  release's unread file, or the previous release read it whole, or there is none);
- LOW 1 when the previous release shipped the same bytes, also unread (no new failure).

The same rule id marks a version Stage 3 could not read at all, and a rule that raised on it
(`stages.ast.analyse_batch`, `core.guard.guarded`). A file over `MAX_SOURCE_BYTES` (16 MiB) is
left to Stage 2's `static.oversized-source`.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from kitsunox.core.guard import CODE_UNANALYSED, unanalysed
from kitsunox.core.models import Finding, Severity
from kitsunox.stages.ast import CodeChange, PathUnread, Profile

MAX_FILES: Final = 5  # files named per finding
SAME_NOTE: Final = " The previous release shipped the same file, also not read whole."


def _unread(*profiles: Profile | None) -> dict[str, PathUnread]:
    out: dict[str, PathUnread] = {}
    for profile in profiles:
        for item in profile.unread if profile is not None else ():
            out.setdefault(item.path, item)
    return out


class Unanalysed:
    """`code.unanalysed` (module doc)."""

    id: Final = CODE_UNANALYSED
    version: Final = 1

    def evaluate_code(self, change: CodeChange) -> Sequence[Finding]:
        now = _unread(change.after, change.install, change.load)
        if not now:
            return ()
        before = _unread(change.before, change.install_before)
        new = {
            p: u for p, u in now.items() if (old := before.get(p)) is None or old.sha256 != u.sha256
        }
        same = {p: u for p, u in now.items() if p not in new}
        out = []
        for found, severity, note in ((new, Severity.MEDIUM, ""), (same, Severity.LOW, SAME_NOTE)):
            if not found:
                continue
            items = sorted(found.values(), key=lambda u: u.path)
            shown = ", ".join(f"`{u.path}` ({u.why})" for u in items[:MAX_FILES])
            more = f" and {len(items) - MAX_FILES} more" if len(items) > MAX_FILES else ""
            out.append(
                unanalysed(
                    self.id,
                    f"Stage 3 read {len(items)} code file{'s' if len(items) > 1 else ''} only "
                    f"in part: {shown}{more}; their capabilities",
                    items[0].why,
                    path=items[0].path,
                    severity=severity,
                    note=note,
                )
            )
        return out


RULES: Final = (Unanalysed(),)
