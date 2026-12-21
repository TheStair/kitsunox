"""Strings that change with each release while what they belong to stays the same (shared by
`npm.install-script-changed`'s comparison and `stages.funnel.install_fingerprint`)."""

from __future__ import annotations

import re
from typing import Final

# Strings a generated install script embeds that change with each release while the code stays
# the same: a version in any form (`1.2.3`, `v1.2.3-canary.4+b5`; not part of a dotted quad, so
# an IP address is never one), a date or build stamp (`2026-11-04`, `20261104`,
# `202611041730`), a digest or commit hash (7-12, 32, 40, 64, 96 or 128 hex digits with a
# letter and a digit), an integrity value (`sha512-...`).
_HEX: Final = (
    r"(?:[0-9a-f]{7,12}|[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})"
)
VOLATILE: Final = re.compile(
    r"sha(?:256|384|512)-[A-Za-z0-9+/]{43,86}={0,2}"
    r"|(?<![\w.])v?\d+\.\d+\.\d+(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?(?:\+[0-9A-Za-z.-]+)?(?![\w.]*\.\d)"
    r"|\b\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?Z?)?\b"
    rf"|\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d){_HEX}\b"
    r"|\b20\d{6}(?:\d{2,6})?\b"
    # v8 (step 4 W13i): a bundler's content-hash file name: esbuild's `chunk-7TFTN4FI.js`
    # (8 upper-case letters and digits), Rollup and Vite's `[name]-[hash].js` (8 or more
    # letters, digits, `_` or `-` with a letter and a digit, after a hyphen)
    r"|(?<=[\w-])-(?:(?<=chunk-)[A-Z0-9]{8}|(?=[\w-]*\d)(?=[\w-]*[A-Za-z])[A-Za-z0-9_-]{8,})"
    r"(?=\.(?:m?js|cjs|css)\b)"
)


def masked(text: str) -> str:
    """`text` with every `VOLATILE` string replaced by NUL."""
    return VOLATILE.sub("\x00", text)
