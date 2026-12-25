"""A budget of steps for one reading of one file (fix loop F2, 2026-12-24).

Some readers walk a call's argument together with what its names hold, for each call: a
crafted file can make that walk repeat (calls nested inside calls' arguments, thousands deep)
until one file takes minutes. Such a reader counts the nodes it visits in a `Work`; once the
budget is spent it stops, and the extractor says the file was not read whole
(`FileCapabilities.unread`, reported by Stage 3's `code.unanalysed`): never a quiet "nothing
found". The budget is far above what any ordinary file needs (`MAX_WORK`, or twice the file's
size in bytes when that is more), so ordinary files read as they did.
"""

from __future__ import annotations

from typing import Final

MAX_WORK: Final = 2_000_000  # node visits per file and reading, at least


class Work:
    """Steps one reading of one file may take: `budget`, at least `MAX_WORK`. Not
    thread-safe: one per file and reading."""

    def __init__(self, size: int = 0, budget: int = MAX_WORK) -> None:
        self.budget = max(budget, 2 * size)
        self.spent = 0
        self.exhausted = False

    def spend(self, steps: int = 1) -> bool:
        """Counts `steps`; False once the budget is spent (and from then on)."""
        self.spent += steps
        if self.spent > self.budget:
            self.exhausted = True
        return not self.exhausted
