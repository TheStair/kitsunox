"""What a call calls, by name, when the callee isn't written as that name (fix loop F4).

The readers of sinks and runners (`lang.payloads`, `lang.programs`) matched a call by the name
its callee is written with: an identifier (`eval(...)`) or a property (`cp.spawn(...)`). The
review of #8 (R8-10, R8-12) showed the cheap ways around that, which obfuscators and bundlers
write by themselves:

- the indirect call `(0, eval)(...)` (a sequence's last expression is what is called);
- a subscript with a constant key (`global["eval"](...)`, `cp["spawn"](...)`; on the global
  object also a key the fold builds: `globalThis["ev" + "al"]`);
- the Function constructor reached through `constructor` twice (`[].constructor.constructor`);
- an alias: a name given a callee (`const E = eval`, `let run; run = cp.spawn`, an alias of
  an alias), or a destructured key renamed (`const { runInThisContext: r } = require("vm")`).

`callee_name` reads a callee as the name it stands for. Aliases are found by name in the
whole file (`aliases`), not by scope: a name the file gives a sink somewhere counts as that
sink wherever it is called. This only adds candidate calls, each of which a reader still
tests as before (a decoded payload, a shipped program's path). Nothing runs.
"""

from __future__ import annotations

from collections.abc import Mapping
from functools import cache
from typing import Final

import tree_sitter as ts

from kitsunox.lang.cursor import joint_matches
from kitsunox.lang.fold import NODE_GLOBALS, Folder, fold_string

MAX_ALIAS_HOPS: Final = 3  # an alias of an alias of an alias
MAX_UNWRAP: Final = 16  # parentheses and sequences around a callee
# Objects whose keys are globals: `global["eval"]`, `this["eval"]` at the top of a script.
GLOBAL_OBJECTS: Final = NODE_GLOBALS | frozenset({"window", "self", "this"})
_ALIAS_QUERY: Final = """
(variable_declarator name: (identifier) @alias value: [(identifier) (member_expression)
  (subscript_expression) (parenthesized_expression)] @value)
(assignment_expression left: (identifier) @alias right: [(identifier) (member_expression)
  (subscript_expression) (parenthesized_expression)] @value)
(pair_pattern key: (property_identifier) @key value: (identifier) @alias)
(pair_pattern key: (property_identifier) @key value: (assignment_pattern left: (identifier)
  @alias))
"""


@cache
def _alias_query(language: ts.Language) -> ts.Query:
    return ts.Query(language, _ALIAS_QUERY)


def _text(node: ts.Node | None) -> str:
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", errors="replace")


def unwrapped(node: ts.Node | None) -> ts.Node | None:
    """`node` without parentheses around it, and a sequence as its last expression: `(0,
    eval)` is `eval`."""
    for _ in range(MAX_UNWRAP):
        if node is None:
            return None
        if node.type == "parenthesized_expression" or node.type == "sequence_expression":
            inner = [c for c in node.named_children if c.type != "comment"]
            node = inner[-1] if inner else None
        else:
            return node
    return None


def callee_name(
    function: ts.Node | None,
    aliases: Mapping[str, str] | None = None,
    folder: Folder | None = None,
) -> str | None:
    """The name `function` (a call's callee) stands for (module docstring), or None. A plain
    identifier is its own name unless `aliases` gives it another."""
    node = unwrapped(function)
    if node is None:
        return None
    if node.type == "identifier":
        name = _text(node)
        return aliases.get(name, name) if aliases else name
    if node.type == "member_expression":
        name = _text(node.child_by_field_name("property"))
        if name == "constructor":
            inner = unwrapped(node.child_by_field_name("object"))
            if (
                inner is not None
                and inner.type == "member_expression"
                and _text(inner.child_by_field_name("property")) == "constructor"
            ):
                return "Function"
        return name or None
    if node.type == "subscript_expression":
        return subscript_key(node, folder)
    return None


def subscript_key(node: ts.Node, folder: Folder | None = None) -> str | None:
    """The constant key of a subscript (`x["spawn"]`), or on the global object a key the fold
    builds (`globalThis["ev" + "al"]`); None otherwise."""
    index = unwrapped(node.child_by_field_name("index"))
    if index is None:
        return None
    if index.type in ("string", "template_string"):
        return fold_string(index)
    target = unwrapped(node.child_by_field_name("object"))
    if folder is not None and target is not None and _text(target) in GLOBAL_OBJECTS:
        return folder.value(index)
    return None


def aliases(
    root: ts.Node, language: ts.Language, names: frozenset[str], folder: Folder | None = None
) -> dict[str, str]:
    """The names the file gives one of `names` (module docstring): alias -> the name it
    stands for, `MAX_ALIAS_HOPS` aliases deep. An alias that is itself one of `names` is left
    out: it already reads as itself."""
    out: dict[str, str] = {}
    pending: list[tuple[str, ts.Node]] = []
    # One walk for every reader of the file (`lang.programs`, `lang.payloads`).
    for _, match in joint_matches("alias", _alias_query(language), root, language):
        alias = _text(match["alias"][0])
        if alias in names:
            continue
        if "key" in match:
            key = _text(match["key"][0])
            if key in names:
                out.setdefault(alias, key)
            continue
        pending.append((alias, match["value"][0]))
    for _ in range(MAX_ALIAS_HOPS):
        found = False
        for alias, value in pending:
            if alias in out:
                continue
            name = callee_name(value, out, folder)
            if name in names:
                out[alias] = name
                found = True
        if not found:
            break
    return out
