"""Tree-sitter query cursors that stay linear on deeply nested code.

tree-sitter 0.25 keeps a query state's start depth in 16 bits: a pattern that starts deeper
than 65,535 levels (a chain of 66,000 `"a" + "a" + ...` terms, about 260 KB) is never retired,
and every later node is matched against all of them, so a query over such a file grows
quadratically (70,000 terms: 20 s; 100,000: 37 s). Every query in `lang` uses `cursor`, which
starts no pattern deeper than `MAX_QUERY_DEPTH`; `too_deep` tells a file that deep, which
Stage 3 then reports as unparsed rather than half read (review fix, step 4).
"""

from __future__ import annotations

from typing import Final

import tree_sitter as ts

MAX_QUERY_DEPTH: Final = 60_000


def cursor(query: ts.Query) -> ts.QueryCursor:
    """A cursor for `query` that starts no pattern deeper than `MAX_QUERY_DEPTH`."""
    out = ts.QueryCursor(query)
    out.set_max_start_depth(MAX_QUERY_DEPTH)
    return out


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


def parsed(parser: ts.Parser, content: bytes) -> ts.Tree:
    """`content` parsed, or, when it nests deeper than `MAX_QUERY_DEPTH` (`too_deep`), a
    stand-in tree that is only a parse error."""
    tree = parser.parse(content)
    return parser.parse(_TOO_DEEP_STANDIN) if too_deep(tree.root_node) else tree
