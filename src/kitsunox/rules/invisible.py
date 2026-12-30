"""Stage 2 file rule: a payload written in invisible characters (step 4 W21b, the analysis' R8).

Unicode's variation selectors (U+FE00-U+FE0F and U+E0100-U+E01EF, 256 code points) change how
the character before them is drawn, and are drawn as nothing themselves. An editor, a diff and
a code review show a run of them as an empty string. The GlassWorm family (2025) and the
DataDog sample the analysis read (`@aifabrix/miso-client@4.7.2`: `eval(Buffer.from(s(`...`)))`,
`notes/step4/analysis-2.md`) hide their code that way: each selector stands for one byte
(U+FE00-U+FE0F for 0-15, U+E0100-U+E01EF for 16-255), and a few lines of visible code decode
the run and run it.

Text uses one selector after a character (an emoji's U+FE0F); no writing system needs a run of
them. `static.invisible-unicode` fires on a run of at least `MIN_RUN` (16) in a row, in a
JavaScript or TypeScript file (Stage 2's path step drops the match in any other file,
`stages.static._scoped`). The evidence shows the run's length and the first bytes it decodes
to, so the reviewer sees what the screen doesn't. MEDIUM, weight 3, one finding per file (the
longest run).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import ClassVar, Final

from kitsunox.core.models import Severity
from kitsunox.core.rules import FileMatch

MIN_RUN: Final = 16
PREVIEW_BYTES: Final = 48
RUN: Final = re.compile(r"[\ufe00-\ufe0f\U000e0100-\U000e01ef]{" + str(MIN_RUN) + ",}")


def decode(run: str) -> bytes:
    """The bytes a run of variation selectors stands for (module docstring)."""
    out = bytearray()
    for char in run:
        code = ord(char)
        out.append(code - 0xFE00 if code <= 0xFE0F else code - 0xE0100 + 16)
    return bytes(out)


def preview(data: bytes) -> str:
    """`data`'s first `PREVIEW_BYTES` as printable text: other bytes as `\\xNN`."""
    shown = data[:PREVIEW_BYTES]
    text = "".join(chr(b) if 0x20 <= b < 0x7F else f"\\x{b:02x}" for b in shown)
    return text + ("..." if len(data) > PREVIEW_BYTES else "")


class InvisibleUnicode:
    """A run of `MIN_RUN` or more variation selectors in a JavaScript or TypeScript file (module
    docstring). MEDIUM 3, at most one finding per file, at the longest run."""

    id: ClassVar[str] = "static.invisible-unicode"
    version: ClassVar[int] = 1
    severity: ClassVar[Severity] = Severity.MEDIUM
    weight: ClassVar[float] = 3.0
    title: ClassVar[str] = "Code hidden in invisible characters"
    EXTENSIONS: ClassVar[frozenset[str]] = frozenset(
        {"js", "cjs", "mjs", "jsx", "ts", "cts", "mts", "tsx"}
    )

    def evaluate_text(self, text: str) -> Sequence[FileMatch]:
        runs = [] if text.isascii() else list(RUN.finditer(text))
        if not runs:
            return ()
        longest = max(runs, key=lambda m: (m.end() - m.start(), -m.start()))
        data = decode(longest.group())
        line = text.count("\n", 0, longest.start()) + 1
        line_start = text.rfind("\n", 0, longest.start()) + 1
        line_end = text.find("\n", longest.end())
        before = text[max(line_start, longest.start() - 60) : longest.start()]
        after = text[
            longest.end() : min(longest.end() + 60, len(text) if line_end < 0 else line_end)
        ]
        total = sum(m.end() - m.start() for m in runs)
        return (
            FileMatch(
                rule_id=self.id,
                rule_version=self.version,
                severity=self.severity,
                weight=self.weight,
                title=self.title,
                explanation=(
                    f"The file holds {len(runs)} run{'s' if len(runs) != 1 else ''} of "
                    f"invisible Unicode variation selectors ({total} in all; the longest, "
                    f"line {line}, has {len(data)}). Editors and diffs show them as nothing. "
                    "Each stands for one byte: code that decodes such a run and runs it is a "
                    "known way to hide a payload in plain sight (GlassWorm). The snippet shows "
                    "the bytes the longest run decodes to."
                ),
                line=line,
                snippet=f"{before}[{len(data)} invisible: {preview(data)}]{after}",
            ),
        )
