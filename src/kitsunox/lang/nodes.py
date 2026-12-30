"""What a syntax node says, read once."""

from __future__ import annotations

import tree_sitter as ts


def node_text(node: ts.Node | None) -> str:
    """`node`'s source text, `""` without one. `Node.text` copies the node's bytes at every
    read, so it is read once: it is asked millions of times for a large bundle."""
    if node is None or (text := node.text) is None:
        return ""
    return text.decode("utf-8", errors="replace")
