"""Strings that change with each release while what they belong to stays the same (shared by
`npm.install-script-changed`'s comparison and `stages.funnel.install_fingerprint`)."""

from __future__ import annotations

import re
from typing import Final

# Strings a generated install script embeds that change with each release while the code stays
# the same: a version in any form (`1.2.3`, `v1.2.3-canary.4+b5`; not part of a dotted quad, so
# an IP address is never one; since fingerprint v5 a prerelease or a build is masked up to
# 256 characters and the rest left as it is, and a content hash is at most 64), a date or
# build stamp (`2026-11-04`, `20261104`,
# `202611041730`), a digest or commit hash (7-12, 32, 40, 64, 96 or 128 hex digits with a
# letter and a digit), an integrity value (`sha512-...`).
#
# Linear in the text (fix loop F1, ultrareview of #7 finding 7, U9-7): a version's patch,
# prerelease and build are possessive and bounded, and so are the look-arounds, so a failed
# match no longer re-scans the rest of the run from every shorter split (`1.2.3-` + a million
# letters + `_.1`, and `a-a-a-...` with no `.js`, were quadratic: a worker for hours).
_HEX: Final = (
    r"(?:[0-9a-f]{7,12}|[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})"
)
VOLATILE: Final = re.compile(
    r"sha(?:256|384|512)-[A-Za-z0-9+/]{43,86}={0,2}"
    r"|(?<![\w.])v?\d+\.\d+\.\d++(?:-[0-9A-Za-z][0-9A-Za-z.-]{0,255}+)?(?:\+[0-9A-Za-z.-]{1,256}+)?"
    r"(?![\w.]{0,256}\.\d)"
    r"|\b\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?Z?)?\b"
    rf"|\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d){_HEX}\b"
    r"|\b20\d{6}(?:\d{2,6})?\b"
    # v8 (step 4 W13i): a bundler's content-hash file name: esbuild's `chunk-7TFTN4FI.js`
    # (8 upper-case letters and digits), Rollup and Vite's `[name]-[hash].js` (8 or more
    # letters, digits, `_` or `-` with a letter and a digit, after a hyphen)
    r"|(?<=[\w-])-(?:(?<=chunk-)[A-Z0-9]{8}"
    r"|(?=[A-Za-z0-9_-]{0,63}\d)(?=[A-Za-z0-9_-]{0,63}[A-Za-z])[A-Za-z0-9_-]{8,64}+)"
    r"(?=\.(?:m?js|cjs|css)\b)"
)
# A data file over this many bytes is hashed as it is, not masked (`stages.funnel._data_hash`).
MAX_MASKED_BYTES: Final = 1024 * 1024


def masked(text: str) -> str:
    """`text` with every `VOLATILE` string replaced by NUL."""
    return VOLATILE.sub("\x00", text)
