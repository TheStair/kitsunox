"""What a shipped file is by its path: the files a package carries that never run
(documentation, type declarations, source maps, tests, examples).

Stage 2 lowers a match in such a file (`stages.static._demoted`) and ranks it last in a
partial read; `static.html-redirector` leaves such files out when it counts a package's files
(`ecosystems/npm/rules/hosted_page.py`). Moved here from `stages/static.py` in step 4 W19, so
an npm artifact rule can use it without importing Stage 2; nothing about it changed.
"""

from __future__ import annotations

import re
from typing import Final

from kitsunox.util.binary import SOURCE_EXTENSIONS, extension

# Files npm ships that never run: documentation, type declarations, source maps, tests, by
# their extension or directory (`non_executing`).
NON_EXECUTING: Final = re.compile(
    r"\.(?:md|markdown|mdx|txt|rst|d\.ts|d\.mts|d\.cts|map)$"
    r"|(?:^|/)(?:docs?|examples?|test|tests|__tests__|fixtures?)/",
    re.IGNORECASE,
)
# Documentation by its name (`README`, `CHANGELOG.md`, `LICENSE`, `HISTORY`, `SECURITY.md`).
# Step 4 W4: a name counts only for a file that isn't code (`CODE_EXTENSIONS`). Until then
# `lib/history.js` or `security.js` was documentation, so an exfiltration URL in it was LOW.
DOC_NAMES: Final = re.compile(
    r"(?:^|/)(?:readme|changelog|license|contributing|history|security)[^/]*$",
    re.IGNORECASE,
)
# Extensions of code that runs: the source and script extensions but JSON, which is data.
CODE_EXTENSIONS: Final = SOURCE_EXTENSIONS - {"json", "json5"}


def non_executing(path: str) -> bool:
    """Whether `path` is a file npm ships that never runs: a documentation, type declaration
    or source-map extension, a documentation, example or test directory (`NON_EXECUTING`), or
    a documentation name on a file that isn't code (`DOC_NAMES`, `CODE_EXTENSIONS`)."""
    if NON_EXECUTING.search(path):
        return True
    return DOC_NAMES.search(path) is not None and extension(path) not in CODE_EXTENSIONS
