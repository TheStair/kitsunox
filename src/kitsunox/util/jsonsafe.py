"""JSON from package content, read so that no document can fail a stage (fix loop F1, K-5).

`json.loads` raises `RecursionError` on a document nested about 1,000 deep (`[` x 100,000 under
a claimed binary name failed `static.disguised-file`; a `package.json` the same way failed
every reader of it), and `ValueError` on a number over 4,300 digits; pydantic refuses to
validate or write a value nested about 200 deep, so a manifest that deep in a record fails the
stage that writes or reads it. JavaScript's `JSON.parse` reads all of these, so npm installs
such a package as it is: treating its `package.json` as unreadable would hide its `main`,
`exports` and hooks from every rule that reads them.

`loads` reads them as JavaScript would, with every container nested deeper than
`MAX_JSON_DEPTH` levels replaced by `None` (`capped`): the fields that matter (`scripts`,
`main`, `exports`, the dependency lists) are a few levels deep. A malformed document still
raises `ValueError`, as `json.loads` does.

Known limit: an `exports` target nested under more than `MAX_JSON_DEPTH` levels of conditions
(Node follows any depth) is cut with its container, so it is no entry point to Stage 3; the
hooks and `main` of such a `package.json` are still read.
"""

from __future__ import annotations

import json
import re
from typing import Any, Final

# Under pydantic's ~200 with the records that wrap a manifest (a candidate, a batch).
MAX_JSON_DEPTH: Final = 128
_INT_DIGITS: Final = 4000  # under Python's 4,300-digit limit for `int(str)`
# What changes the nesting: a string (skipped whole) or a bracket. A string never closed runs
# to the end, so it is read once (review round 1 of the fix loop: a failed string token was
# tried again at every later `"`, quadratic in `\\"` x N after a deep prefix).
_TOKEN: Final = re.compile(r'"(?:[^"\\]|\\.)*+(?:"|\\?\Z)|[\[\]{}]', re.DOTALL)


def _number(text: str) -> int | float:
    """A JSON integer: as Python's `int` when it can be, else the double `JSON.parse` reads."""
    return int(text) if len(text) <= _INT_DIGITS else float(text)


def loads(raw: str | bytes | bytearray) -> Any:
    """`raw` parsed (module doc): `json.loads`, with long integers read as doubles, too-deep
    containers cut to `None`. Raises `ValueError` for malformed JSON. (A registry response is
    read by `FetchedResponse.json`, whose callers say a too-deep one is malformed; its
    manifests are `capped` where a record takes them, `Packument.snapshot`.)"""
    try:
        parsed = json.loads(raw, parse_int=_number)
    except RecursionError:
        text = raw if isinstance(raw, str) else bytes(raw).decode("utf-8", "replace")
        parsed = json.loads(_shallow(text), parse_int=_number)
    return capped(parsed)


def _shallow(text: str, limit: int = MAX_JSON_DEPTH) -> str:
    """`text` with each container that opens deeper than `limit` written as `null`."""
    out: list[str] = []
    depth = 0
    skip_from = -1  # depth at which the container being cut opened, -1: none
    at = 0
    for token in _TOKEN.finditer(text):
        kind = token.group(0)[0]
        if kind == '"':
            continue
        if kind in "[{":
            depth += 1
            if skip_from < 0 and depth > limit:
                out.append(text[at : token.start()])
                out.append("null")
                skip_from = depth
        else:
            if skip_from == depth:
                at = token.end()
                skip_from = -1
            depth -= 1
    if skip_from >= 0:
        return "".join(out)  # never closed: malformed, `json.loads` says so
    out.append(text[at:])
    return "".join(out)


def capped(value: Any, limit: int = MAX_JSON_DEPTH) -> Any:
    """`value` (a parsed JSON document) itself when it nests at most `limit` containers deep,
    else a copy whose deeper containers are `None`. Iterative."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    deep = False
    while stack:
        current, depth = stack.pop()
        if not isinstance(current, (dict, list)):
            continue
        children = current.values() if isinstance(current, dict) else current
        if depth > limit:
            deep = True
            break
        stack.extend((child, depth + 1) for child in children if isinstance(child, (dict, list)))
    return _copy(value, limit) if deep else value


def _copy(value: Any, limit: int) -> Any:
    """`value` with containers deeper than `limit` replaced by `None`, built iteratively."""

    def empty(item: Any) -> Any:
        return {} if isinstance(item, dict) else []

    if not isinstance(value, (dict, list)):
        return value
    root = empty(value)
    stack: list[tuple[Any, Any, int]] = [(value, root, 1)]
    while stack:
        source, target, depth = stack.pop()
        items = source.items() if isinstance(source, dict) else enumerate(source)
        for key, child in items:
            if isinstance(child, (dict, list)):
                if depth + 1 > limit:
                    copied: Any = None
                else:
                    copied = empty(child)
                    stack.append((child, copied, depth + 1))
            else:
                copied = child
            if isinstance(target, dict):
                target[key] = copied
            else:
                target.append(copied)
    return root
