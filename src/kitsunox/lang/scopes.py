"""A file's functions and what each declares, from one query walk (Stage 3 speed-up,
2026-12-30).

`lang.flow` (a value handed to a function the file defines) and `lang.taint` (the function a
name is declared in) each visited every node of a file in Python to find its functions and
declarations: 0.3 to 0.6 s for each on a 2 MB bundle, several times per file. A tree-sitter
query finds the same nodes in one walk made in C, and within `lang.memo.file_scope` the walk is
shared by every reader of the tree. What is computed is what the Python walks computed, in the
same order (`tests/lang/test_one_walk.py` compares them with those walks).
"""

from __future__ import annotations

from functools import cache
from typing import Final

import tree_sitter as ts

from kitsunox.lang.cursor import cursor
from kitsunox.lang.fold import FUNCTION_NODES
from kitsunox.lang.memo import per_file
from kitsunox.lang.nodes import node_text

_DECLARING: Final = "variable_declarator"
_BINDING_NODES: Final = frozenset({"identifier", "shorthand_property_identifier_pattern"})

Span = tuple[int, int]


@cache
def _query(language: ts.Language) -> ts.Query:
    # "function" is only the keyword (no named node) in these grammars
    functions = " ".join(f"({kind})" for kind in sorted(FUNCTION_NODES - {"function"}))
    return ts.Query(language, f"[{functions}] @function\n({_DECLARING}) @declarator")


def _found(root: ts.Node, language: ts.Language) -> dict[str, list[ts.Node]]:
    return per_file(
        ("scopes", root.id, root.start_byte, root.end_byte),
        root,
        lambda: cursor(_query(language)).captures(root),
    )


def function_nodes(root: ts.Node, language: ts.Language) -> list[ts.Node]:
    """Every function (`FUNCTION_NODES`) under `root`, a file's whole tree: a function before
    those inside it, and of two that don't hold each other the later one first (the order of
    a walk from a stack of children, which decides the functions of one name are followed
    in)."""
    found = _found(root, language).get("function", [])
    return sorted(found, key=lambda node: (-node.end_byte, node.start_byte))


def declarations(root: ts.Node, language: ts.Language) -> dict[Span, set[str]]:
    """The names each function (by its span) declares: its parameters, and the names of the
    `const`, `let` and `var` declarations whose nearest function it is (patterns included);
    the file's own by the span of its `program`. Callers must not change it."""
    return per_file(
        ("declarations", root.id, root.start_byte, root.end_byte),
        root,
        lambda: _declarations(root, language),
    )


def _declarations(root: ts.Node, language: ts.Language) -> dict[Span, set[str]]:
    out: dict[Span, set[str]] = {}
    functions: list[Span] = []
    for node in _found(root, language).get("function", []):
        parameters = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
        span = (node.start_byte, node.end_byte)
        functions.append(span)
        out.setdefault(span, set()).update(node_text(n) for n in pattern_names(parameters))
    functions.sort(key=lambda span: (span[0], -span[1]))
    declarators = _found(root, language).get("declarator", [])
    program = (root.start_byte, root.end_byte) if root.type == "program" else None
    around: list[Span] = []  # the functions around the position reached, outermost first
    following = 0
    for start, end, node in sorted(
        ((n.start_byte, n.end_byte, n) for n in declarators), key=lambda item: item[:2]
    ):
        while following < len(functions) and functions[following][0] <= start:
            span = functions[following]
            while around and around[-1][1] <= span[0]:
                around.pop()
            around.append(span)
            following += 1
        while around and around[-1][1] <= start:
            around.pop()
        holder = next((s for s in reversed(around) if s[1] >= end and s != (start, end)), program)
        if start == end:  # nothing written there (a parse error): the spans can't tell
            holder = _holder(node)
        if holder is not None:
            names = pattern_names(node.child_by_field_name("name"))
            out.setdefault(holder, set()).update(node_text(n) for n in names)
    return out


def _holder(node: ts.Node) -> Span | None:
    """The span of the nearest function around `node`, or of the program; None for a tree
    whose root is a parse error."""
    parent = node.parent
    while parent is not None and parent.type not in FUNCTION_NODES and parent.type != "program":
        parent = parent.parent
    return (parent.start_byte, parent.end_byte) if parent is not None else None


def pattern_names(pattern: ts.Node | None) -> list[ts.Node]:
    """The names a declaration or parameter pattern binds (not a default value's names)."""
    out: list[ts.Node] = []
    stack = [pattern] if pattern is not None else []
    while stack:
        node = stack.pop()
        kind = node.type
        if kind in _BINDING_NODES:
            out.append(node)
        elif kind in ("assignment_pattern", "object_assignment_pattern"):
            stack.append(node.child_by_field_name("left") or node.named_children[0])
        elif kind == "pair_pattern":
            if (value := node.child_by_field_name("value")) is not None:
                stack.append(value)
        else:
            stack.extend(node.named_children)
    return out
