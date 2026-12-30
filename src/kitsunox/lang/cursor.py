"""Tree-sitter query cursors that stay linear on deeply nested code.

tree-sitter 0.25 keeps a query state's start depth in 16 bits: a pattern that starts deeper
than 65,535 levels (a chain of 66,000 `"a" + "a" + ...` terms, about 260 KB) is never retired,
and every later node is matched against all of them, so a query over such a file grows
quadratically (70,000 terms: 20 s; 100,000: 37 s). Every query in `lang` uses `cursor`, which
starts no pattern deeper than `MAX_QUERY_DEPTH`; `too_deep` tells a file that deep, which
Stage 3 then reports as unparsed rather than half read (review fix, step 4).

It also numbers a query's open matches (begun, not yet complete or given up) in 16 bits, and a
walk that holds more than 65,535 of them reads memory that isn't its own: a segmentation fault,
which no `except` catches and which ends Stage 3 for the whole run. A call chain keeps a match
open at every level, so 27 KB of `x.a().a()...` was enough for the joint query (ten open
matches a link), and 67 KB of `x[0][0]...` for the `uses` query alone. `cursor` therefore
stops counting at `MAX_OPEN_MATCHES` and raises `TooManyOpenMatches` (review of decision 0055,
2026-12-30).
"""

from __future__ import annotations

from collections.abc import Callable
from functools import cache
from typing import Final, cast

import tree_sitter as ts

from kitsunox.lang.memo import in_scope, per_file, share, shared

MAX_QUERY_DEPTH: Final = 60_000
MAX_OPEN_MATCHES: Final = 65_535  # tree-sitter can number no more (module docstring)
# A joint walk with more open matches is given up and each reader walks alone, with the same
# result. Ten a link of a call chain, so a chain of about 100 links; 431 files of the live runs
# never needed 128. Low, because a walk's time grows with its open matches at every node, and
# a walk given up is still made to its end (0.8 s for a chain of 7,000 links; 8 s at 8,192).
MAX_JOINT_OPEN: Final = 1024
# Larger files are walked once per query (`joint_matches`), so that no more than one query's
# matches are held at once: for 5 MB files dense in calls, one walk took 41 to 84% more memory.
MAX_JOINT_BYTES: Final = 4 << 20

Matches = list[tuple[int, dict[str, list[ts.Node]]]]


class TooManyOpenMatches(Exception):
    """A walk needed more open matches than its limit, so what it found is not everything."""


class Cursor:
    """A walk of `query` that starts no pattern deeper than `MAX_QUERY_DEPTH` and raises
    `TooManyOpenMatches` rather than hold more than `limit` open matches."""

    def __init__(self, query: ts.Query, limit: int = MAX_OPEN_MATCHES) -> None:
        self._cursor = ts.QueryCursor(query, match_limit=limit)
        self._cursor.set_max_start_depth(MAX_QUERY_DEPTH)

    def matches(self, node: ts.Node) -> Matches:
        return self._whole(self._cursor.matches(node))

    def captures(self, node: ts.Node) -> dict[str, list[ts.Node]]:
        return self._whole(self._cursor.captures(node))

    def _whole[T](self, found: T) -> T:
        if self._cursor.did_exceed_match_limit:
            raise TooManyOpenMatches("more matches open at once than tree-sitter can hold")
        return found


def cursor(query: ts.Query) -> Cursor:
    """The cursor every query in `lang` walks with (`Cursor`)."""
    return Cursor(query)


# The queries every file's analysis asks of its whole tree (Stage 3 speed-up, 2026-12-25), by
# name: one walk of a tree costs the same whatever a query matches (80 ms for a 2.6 MB bundle,
# 520 ms for another of 2.4 MB), and `analyse_source` made eight or more. Within
# `lang.memo.file_scope` they are walked as one query and each reader is given its own
# patterns' matches, in the order its own query gives them (tree-sitter orders the states of
# one walk by start depth, then pattern index, so another query's patterns never reorder a
# query's matches; checked on 1,017 files of 40 packages). `_SHARED_MEMBERS` are read by
# more than one reader of a file and kept for the scope; the others are handed out once.
# A joint walk that raises (`taint`'s source query has a `#match?`, for which py-tree-sitter
# decodes text) or holds over `MAX_JOINT_OPEN` open matches gives nothing: each reader then
# walks alone and fails, or not, as it did.
# Not here: queries a reader asks of a few files only, which hold many matches.
_SHARED_MEMBERS: Final = frozenset({"runner", "alias", "reach_calls", "sources"})


@cache
def _members() -> dict[str, str]:
    # here: these modules import this one
    from kitsunox.lang import at_load, callee, engagement, javascript, payloads, programs, taint

    return {
        "uses": javascript._QUERY,
        "identity": at_load._IDENTITY_QUERY,
        "runner": at_load._RUNNER_QUERY,
        "reach_calls": at_load._CALLS_QUERY,
        "alias": callee._ALIAS_QUERY,
        "program_calls": programs._CALLS_QUERY,
        "sinks": payloads._SINK_QUERY,
        "other_sinks": payloads._OTHER_SINK_QUERY,
        "sources": taint._SOURCE_QUERY,
        "engage": engagement._SINK_QUERY,  # step 4 M4: calls an engagement flow may end at
    }


@cache
def _joint(language: ts.Language) -> tuple[ts.Query, dict[str, tuple[int, int]]] | None:
    """The joint query of `language`, and each member's range of pattern indexes; None when
    a member doesn't compile in this grammar (each reader then walks alone)."""
    ranges: dict[str, tuple[int, int]] = {}
    start = 0
    try:
        for name, source in _members().items():
            count = _pattern_count(ts.Query(language, source))
            ranges[name] = (start, start + count)
            start += count
        joint = ts.Query(language, "\n".join(_members().values()))
    except ts.QueryError:
        return None
    return (joint, ranges) if _pattern_count(joint) == start else None


def _pattern_count(query: ts.Query) -> int:
    count: object = query.pattern_count  # a property in py-tree-sitter 0.25; the stub says a method
    return count if isinstance(count, int) else cast(Callable[[], int], count)()


def joint_matches(member: str, query: ts.Query, node: ts.Node, language: ts.Language) -> Matches:
    """`cursor(query).matches(node)`, where `query` is the joint query `member` (`_members`):
    within `lang.memo.file_scope`, for a whole file of at most `MAX_JOINT_BYTES`, read from
    one walk of the tree for all members. Callers must not change the list or its matches."""
    if (
        not in_scope()
        or node.parent is not None
        or node.end_byte - node.start_byte > MAX_JOINT_BYTES
        or (joint := _joint(language)) is None
    ):
        return cursor(query).matches(node)
    query_all, ranges = joint
    parts = per_file(
        ("joint", id(query_all), node.id, node.start_byte, node.end_byte),
        (query_all, node),
        lambda: _split(_walk(query_all, node), ranges),
    )
    if member not in parts:  # already handed out: walk again
        return cursor(query).matches(node)
    return parts[member] if member in _SHARED_MEMBERS else parts.pop(member)


def _walk(query: ts.Query, node: ts.Node) -> Matches | None:
    try:
        return Cursor(query, MAX_JOINT_OPEN).matches(node)
    except Exception:  # each reader walks alone instead (`_SHARED_MEMBERS`'s comment)
        return None


def _split(found: Matches | None, ranges: dict[str, tuple[int, int]]) -> dict[str, Matches]:
    """The joint walk's matches by member, each with its own query's pattern indexes, in
    the walk's order (a dict the members are taken from, `joint_matches`); none when the
    walk failed."""
    if found is None:
        return {}
    owner: list[tuple[str, int]] = []
    for name, (start, end) in ranges.items():
        owner.extend((name, start) for _ in range(start, end))
    parts: dict[str, Matches] = {name: [] for name in ranges}
    for index, match in found:
        name, start = owner[index]
        parts[name].append((index - start, match))
    return parts


def too_deep(root: ts.Node, limit: int = MAX_QUERY_DEPTH) -> bool:
    """Whether some node under `root` is more than `limit` levels deep. Only subtrees with
    enough nodes to reach that depth are entered, so an ordinary file costs a few steps."""
    if root.descendant_count <= limit:
        return False
    walker = root.walk()
    depth = 0  # counted here: the cursor's own `depth` walks its whole stack
    while True:
        if depth >= limit:
            return True
        node = walker.node
        if node is not None and depth + node.descendant_count > limit and walker.goto_first_child():
            depth += 1
            continue
        while not walker.goto_next_sibling():
            if not walker.goto_parent():
                return False
            depth -= 1


# What a file too deep to read is parsed as instead: a parse error, so every reader treats
# it as a file it can't read (recursive readers would also overflow Python's stack on it).
_TOO_DEEP_STANDIN: Final = b"("


def share_tree(parser: ts.Parser, content: bytes, tree: ts.Tree) -> None:
    """Let `parsed` give `tree` (of `content`, not `too_deep`) to the readers of the running
    `lang.memo.file_scope`: agent writes parsed a bundle again for each target, and once more
    to mask it (2026-12-30)."""
    share(("tree", parser.language, content), tree)


def parsed(parser: ts.Parser, content: bytes) -> ts.Tree:
    """`content` parsed, or, when it nests deeper than `MAX_QUERY_DEPTH` (`too_deep`), a
    stand-in tree that is only a parse error. Within `lang.memo.file_scope` the file's own tree
    (`share_tree`) is given again: a parse of the same bytes gives an equal tree."""
    known = shared(("tree", parser.language, content))
    if isinstance(known, ts.Tree):
        return known
    tree = parser.parse(content)
    return parser.parse(_TOO_DEEP_STANDIN) if too_deep(tree.root_node) else tree
