"""The strings a JavaScript expression builds from constants, without running it (Stage 3).

Two levels:

- `fold_string` reads a literal as JavaScript does: a string, a template without
  substitutions, or a `+` of those, with every escape decoded (`\\x63`, `\\u0063`, `\\u{63}`,
  octal `\\143`, `\\n`, a line continuation). Until step 4 W5 the escapes were dropped, so
  `"\\x63hild_process"` read as `"hild_process"` and loaded nothing.
- `Folder` also follows what code writes to keep a string out of plain sight (step 4 W5):
  a `const` holding a string, `[..].join(s)`, `.split("").reverse().join("")`,
  `String.fromCharCode(<ints>)`, `atob(<literal>)` and
  `Buffer.from(<literal>, "base64"|"hex").toString()`; and (step 4 M3, decision 0045) a list
  of numbers joined with `"."` into an IPv4 address (`Folder._address`: an array of integer
  constant arithmetic, a numeric string's `split`, `.map(Number)`, `.map(x => <arithmetic of
  x>)`, `.reverse()`). Each fold is capped at
  `MAX_FOLD_CHARS` characters and `MAX_FOLD_DEPTH` nested steps. It also tells what a `const`
  stands for when it is Node's `process`, `require`, `module` or the global object
  (`canonical`): `const p = process; p.env` is `process.env`.

A fold keeps which parts of its value are written as they are in one literal of the file
(`Fold.verbatim`). Text that crosses two literals, or comes from an escape or a decoder,
exists only after folding: a regular expression over the file can't see it
(`code.folded-indicator`).

Known limits: a name is resolved lexically, block by block, from where it is used; a `var`
declared in a nested block of a function in between is not seen, so it doesn't hide an outer
`const` of the same name. Only `const` counts, never `let` or `var`, whose value may change.
"""

from __future__ import annotations

import base64
import bisect
import html
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

import tree_sitter as ts

from kitsunox.lang.nodes import node_text

_text = node_text

# A helper's parameter and the numbers it is given (`Folder._helper`).
Given = Mapping[str, Sequence[int | str]]

MAX_FOLD_CHARS: Final = 64 * 1024  # characters of one folded value
MAX_FOLD_DEPTH: Final = 8  # nested folds: a name's value, a decoder's argument, a substitution
MAX_LIST: Final = 4096  # items of an array or a split being folded
# Characters of new folded values one `Folder` may build (review of #6, R6-6): each fold is
# cached, and 20,000 roots of `C + "x"` with a 60,000-character `C` held ~5 GB. Past it the
# folder folds nothing more and says so (`Folder.exhausted`): Stage 3 reports such a file as
# not read whole (`code.unanalysed`), never as clean.
MAX_FOLD_WORK: Final = 16 * 1024 * 1024
# What reading one node of a decoder's body once counts as, in those characters: a body is read
# for every item of its list, about half a microsecond a node.
NODE_WORK: Final = 8

# Functions: each has its own parameters and body (Stage 3's scopes).
FUNCTION_NODES: Final = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "function",
        "generator_function",
        "arrow_function",
        "method_definition",
    }
)
# Nodes whose statements may declare a name for what follows them.
_CONTAINERS: Final = frozenset(
    {"program", "statement_block", "switch_case", "switch_default", "class_static_block"}
)
_DECLARES_NAME: Final = frozenset(
    {"function_declaration", "generator_function_declaration", "class_declaration"}
)
# What `canonical` names: Node's objects a `const` may stand for.
CANONICAL_NAMES: Final = frozenset({"process", "require", "module"})
NODE_GLOBALS: Final = frozenset({"global", "globalThis"})
BROWSER_GLOBALS: Final = frozenset({"window", "self"})

_ESCAPE: Final = re.compile(
    r"\\(?:x(?P<x>[0-9a-fA-F]{2})|u\{(?P<cp>[0-9a-fA-F]+)\}|u(?P<u>[0-9a-fA-F]{4})"
    r"|(?P<oct>[0-3][0-7]{0,2}|[4-7][0-7]?)|(?P<line>\r\n|[\r\n\u2028\u2029])|(?P<char>.))",
    re.DOTALL,
)
_SINGLE: Final = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v"}
# Escapes that hide nothing: control characters, quotes and the backslash itself.
PLAIN_ESCAPES: Final = frozenset(
    {"\\n", "\\r", "\\t", "\\b", "\\f", "\\v", "\\0", "\\\\", '\\"', "\\'", "\\`"}
)
_INTEGER: Final = re.compile(r"0[xX][0-9a-fA-F]+|0[oO][0-7]+|0[bB][01]+|[0-9]+")
_DECIMAL: Final = re.compile(r"0|[1-9][0-9]{0,15}")
_LEGACY_OCTAL: Final = re.compile(r"0[0-7]+")
_BASE64: Final = re.compile(r"[A-Za-z0-9+/]*")
_HEX: Final = re.compile(r"(?:[0-9a-fA-F]{2})*")
_WHITESPACE: Final = re.compile(r"\s+")
BUFFER_ENCODINGS: Final = frozenset({"base64", "base64url", "hex"})
TEXT_ENCODINGS: Final = {
    "utf8": "utf-8",
    "utf-8": "utf-8",
    "latin1": "latin-1",
    "binary": "latin-1",
    "ascii": "latin-1",  # the same for text, which is all a fold is read for
}
# What makes characters of numbers: `String.fromCharCode` cuts each to 16 bits, `fromCodePoint`
# takes a whole code point.
CHARACTER_CALLS: Final = frozenset({"String.fromCharCode", "String.fromCodePoint"})


def decode_escape(raw: str) -> str:
    """The text a JavaScript escape sequence stands for (`\\x63` is `c`, a line continuation
    is nothing). An escape that isn't one is returned as written."""
    match = _ESCAPE.fullmatch(raw)
    if match is None:
        return raw
    if (digits := match.group("x") or match.group("u")) is not None:
        return chr(int(digits, 16))
    if (point := match.group("cp")) is not None:
        value = int(point, 16)
        return chr(value) if value <= 0x10FFFF else "\ufffd"
    if (octal := match.group("oct")) is not None:
        return chr(int(octal, 8))
    if match.group("line") is not None:
        return ""
    char = match.group("char")
    return _SINGLE.get(char, char)


def hiding_escape(raw: str) -> bool:
    """An escape that writes an ordinary character another way (`\\x63` for `c`, `\\/` for
    `/`), as opposed to a control character, a quote or a line continuation."""
    if raw in PLAIN_ESCAPES:
        return False
    match = _ESCAPE.fullmatch(raw)
    return match is not None and match.group("line") is None


def has_hiding_escape(node: ts.Node) -> bool:
    """Whether a string or template (or a `+` or parenthesis of them) has a hiding escape."""
    stack = [node]
    while stack:
        current = stack.pop()
        if current.type == "escape_sequence":
            if hiding_escape(_text(current)):
                return True
            continue
        if current.type in ("string_fragment", "template_substitution") or tagged(current):
            continue  # a tagged template's escapes are the tag's (`String.raw` keeps them)
        stack.extend(current.named_children)
    return False


def _well_formed(value: str) -> str:
    """`value` with UTF-16 surrogate pairs from escapes (`\\uD83D\\uDE00`) joined, and a lone
    surrogate replaced: such text can't be written as UTF-8 (JSON, the cache)."""
    if not any("\ud800" <= c <= "\udfff" for c in value):
        return value
    return value.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")


def unparenthesized(node: ts.Node | None) -> ts.Node | None:
    """`node` without the parentheses around it (comments inside them skipped)."""
    while node is not None and node.type == "parenthesized_expression":
        inner = [c for c in node.named_children if c.type != "comment"]
        if len(inner) != 1:
            return None
        node = inner[0]
    return node


def plus_terms(node: ts.Node) -> list[ts.Node]:
    """The operands of a left-leaning chain of `+` (`a + b + c` is `(a + b) + c`), in source
    order; `[node]` if it isn't one. Iterative: a long concatenation is a deep tree."""
    terms: list[ts.Node] = []
    current: ts.Node | None = node
    while (
        current is not None
        and current.type == "binary_expression"
        and _text(current.child_by_field_name("operator")) == "+"
    ):
        right = current.child_by_field_name("right")
        if right is None:
            break
        terms.append(right)
        current = unparenthesized(current.child_by_field_name("left"))
    if current is not None:
        terms.append(current)
    terms.reverse()
    return terms


def _literal(node: ts.Node) -> str | None:
    """A string, or a template without substitutions, with its escapes decoded."""
    parts = []
    for child in node.named_children:
        if child.type == "string_fragment":
            parts.append(_text(child))
        elif child.type == "escape_sequence":
            parts.append(decode_escape(_text(child)))
        elif child.type == "html_character_reference":  # JSX attribute strings
            parts.append(html.unescape(_text(child)))
        elif child.type == "template_substitution":
            return None
    return "".join(parts)


def tagged(node: ts.Node) -> bool:
    """Whether `node` is the template of a tagged template (`String.raw` or `sql` before it):
    the tag gets the raw text as well and may return anything, so the template alone isn't
    the string (`raw_template` reads the whole call)."""
    if node.type != "template_string":
        return False  # first: a node's parent costs a walk from the root of the tree
    parent = node.parent
    if parent is None or parent.type != "call_expression":
        return False
    arguments = parent.child_by_field_name("arguments")
    return arguments is not None and arguments.id == node.id


def raw_template(node: ts.Node) -> ts.Node | None:
    """The template of a `String.raw` call (`String.raw\x60...\x60`), whose value is the
    text as written: escapes are kept, not decoded. None for any other node."""
    if node.type != "call_expression":
        return None
    template = node.child_by_field_name("arguments")
    tag = unparenthesized(node.child_by_field_name("function"))
    if template is None or template.type != "template_string" or tag is None:
        return None
    return template if re.sub(r"\s+", "", _text(tag)) == "String.raw" else None


def _raw(node: ts.Node) -> str | None:
    """A `String.raw` template without substitutions, as written."""
    parts = []
    for child in node.named_children:
        if child.type == "template_substitution":
            return None
        parts.append(_text(child))
    return "".join(parts)


def fold_string(node: ts.Node | None) -> str | None:
    """The string value of a literal, a template without substitutions, or a `+` of those,
    with escapes decoded (`fold_string` reads only what is written: no names, no calls)."""
    out: list[str] = []
    stack = [node]
    while stack:  # iterative: a `+` nested on the right (`"a" + ("b" + (...))`) is a deep tree
        current = unparenthesized(stack.pop())
        if current is None or tagged(current):
            return None
        template = raw_template(current)
        if template is not None:
            value = _raw(template)
        elif current.type in ("string", "template_string"):
            value = _literal(current)
            value = None if value is None else _well_formed(value)
        elif current.type == "binary_expression":
            terms = plus_terms(current)
            if len(terms) < 2:
                return None
            stack.extend(reversed(terms))
            continue
        else:
            return None
        if value is None:
            return None
        out.append(value)
    return "".join(out)


Spans = tuple[tuple[int, int], ...]


@dataclass(frozen=True, slots=True)
class Fold:
    """A folded string, the spans of it written as they are within one literal, and (decision
    0057) the spans decoded from numbers (`Folder._decoded`)."""

    value: str
    verbatim: Spans = ()
    coded: Spans = ()

    def __add__(self, other: Fold) -> Fold:
        return concat([self, other])

    def part(self, start: int, end: int) -> Fold:
        """`value[start:end]`, verbatim where it lies within one verbatim span."""
        inside = end > start and visible(self.verbatim, start, end)
        return Fold(
            self.value[start:end],
            ((0, end - start),) if inside else (),
            cut_spans(self.coded, start, end),
        )

    @property
    def hidden(self) -> bool:
        """Whether some of it exists only after folding: it isn't one verbatim span."""
        return self.verbatim != ((0, len(self.value)),)


def cut_spans(spans: Spans, start: int, end: int) -> Spans:
    """The parts of `spans` within `[start, end)`, from `start`."""
    return tuple(
        (max(s, start) - start, min(e, end) - start) for s, e in spans if s < end > start < e
    )


def visible(verbatim: Spans, start: int, end: int) -> bool:
    """Whether `[start, end)` of a folded value lies within one verbatim span: written as it
    is in one literal of the file, so a regular expression over the file sees it too. The
    spans are in order and don't overlap (every fold builds them so), so only the last span
    that starts at or before `start` can hold it: a binary search (review of #6, R6-4: a scan
    of every span for every piece of a split was pieces x spans)."""
    index = bisect.bisect_right(verbatim, (start, _NO_END)) - 1
    if index < 0:
        return False
    s, e = verbatim[index]
    return s <= start and end <= e


_NO_END: Final = 1 << 62  # sorts after every span starting at the same offset


def concat(parts: list[Fold]) -> Fold:
    """`parts` joined in order, in time linear in their total size (`a + b + c` copies the
    value so far at every step: a long concatenation would be quadratic)."""
    if len(parts) == 1:
        return parts[0]
    spans: list[tuple[int, int]] = []
    coded: list[tuple[int, int]] = []
    shift = 0
    for part in parts:
        spans.extend((start + shift, end + shift) for start, end in part.verbatim)
        coded.extend((start + shift, end + shift) for start, end in part.coded)
        shift += len(part.value)
    return Fold("".join(part.value for part in parts), tuple(spans), tuple(coded))


def _joined(items: list[Fold], separator: Fold) -> Fold:
    parts: list[Fold] = []
    for index, item in enumerate(items):
        if index:
            parts.append(separator)
        parts.append(item)
    return concat(parts) if parts else Fold("")


class Folder:
    """Folds the expressions of one parsed file, with what it learns about the file's names
    cached. Not thread-safe: one per file and analysis. `budget`: the characters of new
    values it may build (`MAX_FOLD_WORK`); once they are spent (`exhausted`) every fold not
    already cached is None."""

    def __init__(self, budget: int = MAX_FOLD_WORK) -> None:
        self._declared: dict[tuple[int, int, str], dict[str, ts.Node | None]] = {}
        self._parameters: dict[tuple[int, int, str], frozenset[str]] = {}
        self._bindings: dict[tuple[int, int], ts.Node | None] = {}
        self._folds: dict[tuple[int, int, str, int], Fold | None] = {}
        self._scopes: dict[tuple[int, int, str, str], ts.Node | None] = {}
        self._parents: dict[tuple[int, int, str], ts.Node] = {}
        # An array's integers, and the function a name stands for (`_codes`, `_function`).
        self._arrays: dict[tuple[int, int], list[int] | None] = {}
        self._functions: dict[tuple[int, int, str, str], ts.Node | None] = {}
        # `s.split(sep)` by the split value (held, so its id stays its own) and separator:
        # one `const` split at many call sites is split once (R6-4).
        self._splits: dict[tuple[int, str], tuple[Fold, list[Fold] | None]] = {}
        self.budget = budget
        self.work = 0
        self.exhausted = False

    def spend(self, characters: int) -> bool:
        """Counts `characters` of new values against the budget; False once it is spent."""
        self.work += characters
        if self.work > self.budget:
            self.exhausted = True
        return not self.exhausted

    def value(self, node: ts.Node | None, depth: int = 0) -> str | None:
        """The string `node` builds from constants, or None."""
        folded = self.fold(node, depth)
        return None if folded is None else folded.value

    def fold(self, node: ts.Node | None, depth: int = 0) -> Fold | None:
        """`node` folded, with its verbatim spans; None if it isn't built from constants
        alone, or the fold is too deep or too long. Cached per node and depth: a `const`
        used many times is folded once."""
        node = unparenthesized(node)
        if node is None or depth > MAX_FOLD_DEPTH:
            return None
        key = (node.start_byte, node.end_byte, node.type, depth)
        if key in self._folds:
            return self._folds[key]
        if self.exhausted:
            return None
        out = self._fold(node, depth)
        # A name's fold is its `const`'s value, the same object: nothing new is built.
        if out is not None and node.type != "identifier" and not self.spend(len(out.value)):
            return None
        self._folds[key] = out
        return out

    def _fold(self, node: ts.Node, depth: int) -> Fold | None:
        kind = node.type
        template = raw_template(node)
        if template is not None:
            out = self._raw(template, depth)
        elif tagged(node):
            return None
        elif kind in ("string", "template_string"):
            out = self._literal(node, depth)
        elif kind == "binary_expression":
            out = self._plus(node, depth)
        elif kind == "identifier":
            value = self.binding(node)
            out = self.fold(value, depth + 1) if value is not None else None
        elif kind == "call_expression":
            out = self._call(node, depth) or self._decoded(node, depth)
        elif kind in _ADDITIONS:
            out = self._loop(node, depth)
        else:
            return None
        if out is None or len(out.value) > MAX_FOLD_CHARS:
            return None
        return out

    def _literal(self, node: ts.Node, depth: int) -> Fold | None:
        parts: list[Fold] = []
        length = 0
        for child in node.named_children:
            if child.type == "string_fragment":
                text = _text(child)
                part: Fold | None = Fold(text, ((0, len(text)),))
            elif child.type == "escape_sequence":
                part = Fold(decode_escape(_text(child)))
            elif child.type == "html_character_reference":
                part = Fold(html.unescape(_text(child)))
            elif child.type == "template_substitution":
                inner = [c for c in child.named_children if c.type != "comment"]
                part = self.fold(inner[0], depth + 1) if len(inner) == 1 else None
            else:
                continue
            if part is None:
                return None
            parts.append(part)
            length += len(part.value)
            if length > MAX_FOLD_CHARS:
                return None
        return _well_formed_fold(concat(parts) if parts else Fold(""))

    def _raw(self, node: ts.Node, depth: int) -> Fold | None:
        """A `String.raw` template: the text as written, one verbatim span between
        substitutions."""
        parts: list[Fold] = []
        run, length = "", 0
        for child in node.named_children:
            if child.type != "template_substitution":
                run += _text(child)
                continue
            inner = [c for c in child.named_children if c.type != "comment"]
            folded = self.fold(inner[0], depth + 1) if len(inner) == 1 else None
            if folded is None:
                return None
            parts += [Fold(run, ((0, len(run)),)), folded]
            length += len(run) + len(folded.value)
            run = ""
            if length > MAX_FOLD_CHARS:
                return None
        return concat([*parts, Fold(run, ((0, len(run)),))])

    def term(self, node: ts.Node | None, depth: int, *, after: bool) -> Fold | None:
        """One operand of a `+`, folded; `after`: something comes before it, so a decimal
        integer reads as written (`"http://203.0.113." + 9`)."""
        plain = unparenthesized(node)
        if after and plain is not None and plain.type == "number":
            text = _text(plain)
            return Fold(text, ((0, len(text)),)) if _DECIMAL.fullmatch(text) else None
        return self.fold(node, depth + 1)

    def plus_parts(
        self, terms: list[ts.Node], depth: int, *, after: bool = False, length: int = 0
    ) -> tuple[list[Fold], bool]:
        """The leading `terms` of a `+` that fold, each folded, while their value (with
        `length` characters before them) stays within `MAX_FOLD_CHARS`; and whether all of
        them did."""
        parts: list[Fold] = []
        for term in terms:
            part = self.term(term, depth, after=after or bool(parts))
            if part is None:
                return parts, False
            length += len(part.value)
            if length > MAX_FOLD_CHARS:
                return parts, False
            parts.append(part)
        return parts, True

    def _plus(self, node: ts.Node, depth: int) -> Fold | None:
        if _text(node.child_by_field_name("operator")) != "+":
            return None
        parts, whole = self.plus_parts(plus_terms(node), depth)
        return concat(parts) if whole and parts else None

    def _call(self, node: ts.Node, depth: int) -> Fold | None:
        function = unparenthesized(node.child_by_field_name("function"))
        args = _arguments(node)
        if function is None:
            return None
        if function.type == "identifier":
            if _text(function) == "atob" and len(args) == 1:
                raw = self.fold(args[0], depth + 1)
                decoded = _base64(raw.value) if raw is not None else None
                return Fold(decoded.decode("latin-1")) if decoded is not None else None
            return None
        if function.type != "member_expression":
            return None
        name = _text(function.child_by_field_name("property"))
        target = function.child_by_field_name("object")
        if name == "join" and len(args) <= 1:
            items = self._list(target, depth + 1)
            separator = self.fold(args[0], depth + 1) if args else Fold(",", ((0, 1),))
            if items is None and separator is not None and separator.value == ".":
                return self._address(target, depth + 1)
            if items is None or separator is None:
                return None
            if sum(len(i.value) for i in items) + len(separator.value) * len(items) > (
                MAX_FOLD_CHARS
            ):
                return None
            return _joined(items, separator)
        if (maker := _maker(name, target)) and args:
            codes = [_signed(a) for a in args]
            if any(c is None for c in codes) or len(codes) > MAX_FOLD_CHARS:
                return None
            return _characters([c or 0 for c in codes], maker)
        if name == "toString" and len(args) <= 1:
            return self._buffer_text(target, args[0] if args else None, depth)
        return None

    def _buffer_text(
        self, buffer: ts.Node | None, encoding: ts.Node | None, depth: int
    ) -> Fold | None:
        """`Buffer.from(<literal>, "base64"|"base64url"|"hex").toString(<text encoding>)`."""
        buffer = unparenthesized(buffer)
        if buffer is None or buffer.type != "call_expression":
            return None
        if _text(buffer.child_by_field_name("function")) != "Buffer.from":
            return None
        args = _arguments(buffer)
        if len(args) != 2 or self.value(args[1], depth + 1) not in BUFFER_ENCODINGS:
            return None
        text_encoding = "utf8" if encoding is None else self.value(encoding, depth + 1)
        codec = TEXT_ENCODINGS.get(text_encoding or "")
        data = self.value(args[0], depth + 1)
        if codec is None or data is None:
            return None
        raw = _hex(data) if self.value(args[1], depth + 1) == "hex" else _base64(data)
        if raw is None:
            return None
        return _well_formed_fold(Fold(raw.decode(codec, errors="replace")))

    def _list(self, node: ts.Node | None, depth: int) -> list[Fold] | None:
        """An array literal of strings (or a `const` naming one), `s.split(sep)`, or
        `.reverse()` of either."""
        node = unparenthesized(node)
        if node is None or depth > MAX_FOLD_DEPTH:
            return None
        if node.type == "identifier":  # a `const` array (its items may change: a known limit)
            value = self.binding(node)
            return self._list(value, depth + 1) if value is not None else None
        if node.type == "array":
            elements = [c for c in node.named_children if c.type != "comment"]
            if len(elements) > MAX_LIST:
                return None
            items = []
            for element in elements:
                folded = self.fold(element, depth + 1)
                if folded is None:
                    return None
                items.append(folded)
            return items
        if node.type != "call_expression":
            return None
        function = unparenthesized(node.child_by_field_name("function"))
        if function is None or function.type != "member_expression":
            return None
        name = _text(function.child_by_field_name("property"))
        target = function.child_by_field_name("object")
        args = _arguments(node)
        if name == "reverse" and not args:
            listed = self._list(target, depth + 1)
            return None if listed is None else listed[::-1]
        if name == "split" and len(args) == 1:
            whole = self.fold(target, depth + 1)
            separator = self.value(args[0], depth + 1)
            if whole is None or separator is None:
                return None
            key = (id(whole), separator)
            if key not in self._splits:
                if not self.spend(len(whole.value)):
                    return None
                self._splits[key] = (whole, _split(whole, separator))
            pieces = self._splits[key][1]
            return None if pieces is None else list(pieces)
        return None

    def _address(self, node: ts.Node | None, depth: int) -> Fold | None:
        """`<numbers>.join(".")` when the numbers are an IPv4 address (step 4 M3, decision
        0045): four integers from 0 to 255, from `_numbers`. `license-update-checker@1.0.0`
        builds its server so, `'98, 103, 49, 235'.split(",")` mapped through `(o - 37 + 256)
        % 256` and reversed. Any other list of numbers folds to nothing, as before."""
        values = self._numbers(node, depth)
        if values is None or len(values) != 4:
            return None
        if not all(
            isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 255 for v in values
        ):
            return None
        return Fold(".".join(str(v) for v in values))

    def _numbers(self, node: ts.Node | None, depth: int, steps: int = 0) -> list[int | str] | None:
        """The values of a short list built from constants, numbers kept as numbers: an array
        literal of numbers, constant arithmetic or strings (or a `const` naming one), a
        string's `split`, `.reverse()` of a list, and `.map(f)` of a list where `f` is
        `Number` or an arrow function of one parameter whose body is constant arithmetic of it
        (`_arithmetic`). At most `MAX_NUMBERS` items. A `const` is a nested fold (`depth`); a
        step of a method chain is not, and a chain has at most `MAX_CHAIN` of them."""
        node = unparenthesized(node)
        if node is None or depth > MAX_FOLD_DEPTH or steps > MAX_CHAIN:
            return None
        if node.type == "identifier":
            value = self.binding(node)
            return self._numbers(value, depth + 1) if value is not None else None
        if node.type == "array":
            elements = [c for c in node.named_children if c.type != "comment"]
            if len(elements) > MAX_NUMBERS:
                return None
            out: list[int | str] = []
            for element in elements:
                number = _arithmetic(element, {})
                if number is None:
                    text = self.value(element, depth + 1)
                    if text is None:
                        return None
                    out.append(text)
                else:
                    out.append(number)
            return out
        if node.type != "call_expression":
            return None
        function = unparenthesized(node.child_by_field_name("function"))
        if function is None or function.type != "member_expression":
            return None
        name = _text(function.child_by_field_name("property"))
        target = function.child_by_field_name("object")
        args = _arguments(node)
        if name == "reverse" and not args:
            listed = self._numbers(target, depth, steps + 1)
            return None if listed is None else listed[::-1]
        if name == "map" and len(args) == 1:
            listed = self._numbers(target, depth, steps + 1)
            if listed is None:
                return None
            if not self.spend(NODE_WORK * args[0].descendant_count * len(listed)):  # as `_each`
                return None
            mapped = [_mapped(args[0], item) for item in listed]
            return None if any(m is None for m in mapped) else [m for m in mapped if m is not None]
        if name == "split":
            pieces = self._list(node, depth)
            if pieces is None or len(pieces) > MAX_NUMBERS:
                return None
            return [piece.value for piece in pieces]
        return None

    # Text decoded from a list of numbers (decision 0057). `given`: the numbers a helper's
    # parameter holds while its body is read.

    def _decoded(self, node: ts.Node, depth: int, given: Given | None = None) -> Fold | None:
        """What a call decodes from a list of numbers built from constants (`_codes`):
        `[..].map(c => String.fromCharCode(c ^ 90)).join("")`, the same with `.reduce((s, c) =>
        s + ..., "")`, `String.fromCharCode(...[..])` and its `.apply(null, [..])`,
        `Buffer.from([..]).toString()`, `new TextDecoder().decode(new Uint8Array([..]))`, and a
        call of the file's own function of one parameter that only does one of these, or a loop
        (`_loop`), to it."""
        given = given or {}
        function = unparenthesized(node.child_by_field_name("function"))
        args = _arguments(node)
        if function is None or depth > MAX_FOLD_DEPTH:
            return None
        if function.type == "identifier":
            return self._helper(function, args[0], depth, given) if len(args) == 1 else None
        if function.type != "member_expression":
            return None
        name = _text(function.child_by_field_name("property"))
        target = unparenthesized(function.child_by_field_name("object"))
        if target is None:
            return None
        if name == "join" and len(args) == 1 and self.value(args[0], depth + 1) == "":
            return _text_of(self._codes(target, depth, given))
        if name == "reduce" and len(args) == 2 and self.value(args[1], depth + 1) == "":
            read = _parameters(args[0])
            added = _appended(read[1], read[0][0]) if read and len(read[0]) > 1 else None
            items = self._codes(target, depth, given) if added is not None else None
            if read is None or added is None or items is None:
                return None
            return _text_of(self._each(added, read[0][1], items))
        if (maker := _maker(name, target)) and len(args) == 1:
            if args[0].type != "spread_element" or not args[0].named_children:
                return None
            return _characters(self._codes(args[0].named_children[0], depth, given), maker)
        if name == "apply" and _text(target) in CHARACTER_CALLS and len(args) == 2:
            return _characters(self._codes(args[1], depth, given), _text(target))
        if name == "toString" and len(args) <= 1:
            encoding = "utf8" if not args else self.value(args[0], depth + 1)
            if target.type != "call_expression" or len(_arguments(target)) != 1:
                return None
            if _text(target.child_by_field_name("function")) != "Buffer.from":
                return None
            return self._bytes_text(_arguments(target)[0], encoding, depth, given)
        if name == "decode" and len(args) == 1 and target.type == "new_expression":
            if _text(target.child_by_field_name("constructor")) != "TextDecoder":
                return None
            return self._bytes_text(args[0], "utf8", depth, given)
        return None

    def _bytes_text(
        self, node: ts.Node, encoding: str | None, depth: int, given: Given
    ) -> Fold | None:
        codec = TEXT_ENCODINGS.get(encoding or "")
        codes = self._codes(node, depth, given) if codec is not None else None
        if codec is None or codes is None or not all(isinstance(c, int) for c in codes):
            return None
        raw = bytes(int(c) & 0xFF for c in codes)
        return _from_numbers(raw.decode(codec, errors="replace"))

    def _codes(
        self, node: ts.Node | None, depth: int, given: Given, steps: int = 0
    ) -> list[int | str] | None:
        """The items of a list of numbers built from constants: an array literal of integers
        (or a `const` naming one, or a name in `given`), `new Uint8Array`, `Uint8Array.from`,
        `Buffer.from` or `Array.from` of one, `.reverse()`, and `.map(f)` (or `Array.from(list,
        f)`) where `f` is constant arithmetic of its first parameter, or `String.fromCharCode` of
        that (then the items are characters)."""
        node = unparenthesized(node)
        if node is None or depth > MAX_FOLD_DEPTH or steps > MAX_CHAIN:
            return None
        if node.type == "identifier":
            if (known := given.get(_text(node))) is not None:
                return list(known)
            value = self.binding(node)
            return self._codes(value, depth + 1, given, steps) if value is not None else None
        if node.type == "array":
            if not 0 < node.named_child_count <= MAX_LIST:
                return None
            key = (node.start_byte, node.end_byte)
            if key not in self._arrays:
                numbers = [_signed(c) for c in node.named_children if c.type != "comment"]
                whole = all(n is not None for n in numbers) and self.spend(len(numbers))
                self._arrays[key] = [n or 0 for n in numbers] if whole else None
            read = self._arrays[key]
            return None if read is None else list(read)
        if node.type == "new_expression":
            args = _arguments(node)
            if _text(node.child_by_field_name("constructor")) != "Uint8Array" or len(args) != 1:
                return None
            return _bytes(self._codes(args[0], depth, given, steps + 1))
        if node.type != "call_expression":
            return None
        function = unparenthesized(node.child_by_field_name("function"))
        if function is None or function.type != "member_expression":
            return None
        name = _text(function.child_by_field_name("property"))
        args = _arguments(node)
        if (name, len(args)) in (("reverse", 0), ("map", 1)):
            listed, mappers = function.child_by_field_name("object"), args
        elif name == "from" and len(args) in (1, 2) and _text(function) in _LIST_COPIES:
            listed, mappers = args[0], args[1:]
        else:
            return None
        mapper = _parameters(mappers[0]) if mappers else None
        if mappers and mapper is None:
            return None
        items = self._codes(listed, depth, given, steps + 1)
        if items is None or name == "reverse":
            return None if items is None else items[::-1]
        if mapper is not None:
            items = self._each(mapper[1], mapper[0][0], items)
        # `Uint8Array.from`, `Buffer.from`: bytes, once mapped
        return _bytes(items) if name == "from" and _text(function) != "Array.from" else items

    def _each(self, body: ts.Node, name: str, items: list[int | str]) -> list[int | str] | None:
        """`body` for each of `items`, held by `name` (a parameter, or `list[i]` as it is
        written): constant arithmetic of it, or `String.fromCharCode` of that. Read once for
        each distinct item, and each reading is paid by the size of `body` (review of decision
        0057: 4,096 items through a body of 12,000 nodes took 24 s)."""
        plain = unparenthesized(body)
        if plain is None or not self.spend(len(items)):
            return None
        maker = ""
        if plain.type == "call_expression":
            called = _text(plain.child_by_field_name("function"))
            maker = called if called in CHARACTER_CALLS else ""
        if maker:
            args = _arguments(plain)
            if len(args) != 1:
                return None
            plain = args[0]
        # Its nodes, and its text for what a comment or a long literal adds to copy.
        cost = NODE_WORK * plain.descendant_count + (plain.end_byte - plain.start_byte) // 256
        names: dict[str, int | str] | None = None
        read: dict[int | str, int | str] = {}
        for item in items:
            if item in read:
                continue
            if not self.spend(cost):
                return None
            if names is None:
                names = self._constants(plain, name)
            value = _value_of(plain, {**names, name: item})
            if maker:
                value = _character(value, maker)
            if value is None:
                return None
            read[item] = value
        return [read[item] for item in items]

    def _constants(self, body: ts.Node, name: str) -> dict[str, int | str]:
        """The integers the `const` names in `body` stand for (a key: `c ^ KEY`)."""
        out: dict[str, int | str] = {}
        stack, visited = [body], 0
        while stack and visited < MAX_MAPPER_NODES:
            node = stack.pop()
            visited += 1
            if node.type == "identifier" and _text(node) != name:
                number = _signed(self.binding(node))
                if number is not None:
                    out[_text(node)] = number
            elif _text(node) != name:
                stack.extend(node.named_children)
        return out

    def _loop(self, node: ts.Node, depth: int, given: Given | None = None) -> Fold | None:
        """What the loop around `text += String.fromCharCode(<arithmetic of an item>)` (or `text =
        text + ...`) adds to `text`, when that is all the loop does: `for (let i = 0; i <
        codes.length; i++)` with `codes[i]`, `for (const c of codes)`, `codes.forEach(c =>
        ...)`."""
        right = _addition(node)
        if right is None:
            return None
        inner, outer = node, node.parent
        while outer is not None and (
            outer.type in ("expression_statement", "parenthesized_expression")
            or (outer.type == "statement_block" and _only_child(outer) is not None)
        ):
            inner, outer = outer, outer.parent
        if outer is None:
            return None
        codes: ts.Node | None = None
        name = ""
        if outer.type == "for_statement" and _same_node(inner, outer.child_by_field_name("body")):
            name = _counted(outer, right) or ""
            codes = _subscripted(right, name)
        elif outer.type == "for_in_statement":
            left = outer.child_by_field_name("left")
            if left is not None and _text(outer.child_by_field_name("operator")) == "of":
                name, codes = _text(left), outer.child_by_field_name("right")
        elif outer.type in FUNCTION_NODES:
            mapper, call = _parameters(outer, any_body=True), outer.parent
            call = call.parent if call is not None and call.type == "arguments" else None
            function = call.child_by_field_name("function") if call is not None else None
            if (
                mapper is not None
                and function is not None
                and function.type == "member_expression"
                and _text(function.child_by_field_name("property")) == "forEach"
            ):
                name, codes = mapper[0][0], function.child_by_field_name("object")
        if codes is None or not name:
            return None
        items = self._codes(codes, depth, given or {})
        return _text_of(self._each(right, name, items)) if items is not None else None

    def _helper(self, name: ts.Node, argument: ts.Node, depth: int, given: Given) -> Fold | None:
        """A call `d([..])` of the file's own `d`, a function of one parameter whose body
        returns what `_decoded` reads, or `text` after a loop that builds it (`_loop`)."""
        if argument.type not in _LISTS:  # most calls: nothing to look up
            return None
        function = self._function(name)
        read = _parameters(function, any_body=True) if function is not None else None
        if function is None or read is None or len(read[0]) != 1:
            return None
        # The function's text may be copied at every call of it.
        if not self.spend((function.end_byte - function.start_byte) // 256):
            return None
        codes = self._codes(argument, depth, given)
        if codes is None:
            return None
        (parameter,), body = read
        held: Given = {parameter: codes}
        if body.type != "statement_block":
            plain = unparenthesized(body)
            is_call = plain is not None and plain.type == "call_expression"
            return self._decoded(plain, depth + 1, held) if is_call and plain is not None else None
        statements = [c for c in body.named_children if c.type != "comment"]
        if not statements or len(statements) > MAX_HELPER_STATEMENTS:
            return None
        if statements[-1].type != "return_statement":
            return None
        returned = [c for c in statements[-1].named_children if c.type != "comment"]
        value = unparenthesized(returned[0]) if len(returned) == 1 else None
        if value is None:
            return None
        if value.type == "call_expression":
            return self._decoded(value, depth + 1, held) if len(statements) == 1 else None
        if value.type != "identifier":
            return None
        for statement in statements[:-1]:
            added = _added(statement, _text(value))
            if added is not None:
                return self._loop(added, depth + 1, held)
        return None

    def _function(self, identifier: ts.Node) -> ts.Node | None:
        """The function `identifier` names where it is called: a `const`'s, or one declared in
        a block around the call."""
        bound = self.binding(identifier)
        if bound is not None:
            return bound if bound.type in FUNCTION_NODES else None
        name = _text(identifier)
        node = identifier
        visited: list[tuple[int, int, str, str]] = []
        found: ts.Node | None = None
        while (parent := self.parent(node)) is not None:  # as `_resolve` climbs
            key = (parent.start_byte, parent.end_byte, parent.type, name)
            if key in self._functions:
                found = self._functions[key]
                break
            visited.append(key)
            if parent.type in FUNCTION_NODES and name in self._parameters_of(parent):
                break
            if parent.type in _CONTAINERS and name in self._declarations(parent):
                found = self._declared_function(parent, name)
                break
            node = parent
        for key in visited:
            self._functions[key] = found
        return found

    def _declared_function(self, container: ts.Node, name: str) -> ts.Node | None:
        """The one function declaration of `name` directly in `container`."""
        named = [
            c
            for c in container.named_children
            if c.type in _DECLARES_NAME and _text(c.child_by_field_name("name")) == name
        ]
        return named[0] if len(named) == 1 and named[0].type == "function_declaration" else None

    def binding(self, identifier: ts.Node) -> ts.Node | None:
        """The value of the `const` that `identifier` names where it is used, or None: no
        such `const` (a parameter, a `let` or `var`, a function, an import, or nothing)."""
        key = (identifier.start_byte, identifier.end_byte)
        if key not in self._bindings:
            self._bindings[key] = self._resolve(identifier)
        return self._bindings[key]

    def _resolve(self, identifier: ts.Node) -> ts.Node | None:
        """Climbs from `identifier` to the scope that declares its name. What a name means
        from an ancestor up is remembered (`_scopes`): the names of a long chain
        (`"a" + C + C + ...`) share their ancestors, so each is climbed once."""
        name = _text(identifier)
        node = identifier
        visited: list[tuple[int, int, str, str]] = []
        found: ts.Node | None = None
        while (parent := self.parent(node)) is not None:
            key = (parent.start_byte, parent.end_byte, parent.type, name)
            if key in self._scopes:
                found = self._scopes[key]
                break
            visited.append(key)
            kind = parent.type
            if kind in FUNCTION_NODES and name in self._parameters_of(parent):
                break
            if kind == "catch_clause" and name in _names(parent.child_by_field_name("parameter")):
                break
            if kind == "for_in_statement" and name in _names(parent.child_by_field_name("left")):
                break
            if kind == "for_statement" and name in _declared_by(
                parent.child_by_field_name("initializer")
            ):
                break
            if kind in _CONTAINERS:
                declared = self._declarations(parent)
                if name in declared:
                    found = declared[name]
                    break
            node = parent
        for key in visited:
            self._scopes[key] = found
        return found

    def note_plus(self, node: ts.Node) -> None:
        """Remembers `node` (a binary expression) as its operands' parent, through
        parentheses: a tree-sitter node's `parent` is a walk from the root of the tree, so
        climbing a long `+` chain with it is quadratic."""
        for operand in (node.child_by_field_name("left"), node.child_by_field_name("right")):
            while operand is not None and operand.end_byte > operand.start_byte:
                self._parents[(operand.start_byte, operand.end_byte, operand.type)] = node
                if operand.type != "parenthesized_expression":
                    break
                inner = [c for c in operand.named_children if c.type != "comment"]
                operand = inner[0] if len(inner) == 1 else None

    def parent(self, node: ts.Node) -> ts.Node | None:
        """`node`'s parent: from `note_plus` when known, else from the tree."""
        known = self._parents.get((node.start_byte, node.end_byte, node.type))
        return known if known is not None else node.parent

    def plus_parent(self, node: ts.Node) -> ts.Node | None:
        """The `+` `node` is an operand of (through parentheses), from `note_plus`, or
        None."""
        parent = self._parents.get((node.start_byte, node.end_byte, node.type))
        if parent is None or _text(parent.child_by_field_name("operator")) != "+":
            return None
        return parent

    def _parameters_of(self, function: ts.Node) -> frozenset[str]:
        key = (function.start_byte, function.end_byte, function.type)
        if key not in self._parameters:
            names = _names(function.child_by_field_name("parameters"))
            names |= _names(function.child_by_field_name("parameter"))
            if function.type in ("function_expression", "function", "generator_function"):
                names |= _names(function.child_by_field_name("name"))
            self._parameters[key] = frozenset(names)
        return self._parameters[key]

    def _declarations(self, container: ts.Node) -> dict[str, ts.Node | None]:
        """The names the statements directly in `container` declare: a `const`'s value, None
        for any other binding (or a name declared twice)."""
        key = (container.start_byte, container.end_byte, container.type)
        if key in self._declared:
            return self._declared[key]
        out: dict[str, ts.Node | None] = {}

        def declare(name: str, value: ts.Node | None) -> None:
            out[name] = None if name in out else value

        for statement in container.named_children:
            if statement.type == "export_statement":
                inner = statement.child_by_field_name("declaration")
                if inner is None:
                    continue
                statement = inner
            if statement.type in ("lexical_declaration", "variable_declaration"):
                const = statement.children[0].type == "const" if statement.children else False
                for declarator in statement.named_children:
                    if declarator.type != "variable_declarator":
                        continue
                    pattern = declarator.child_by_field_name("name")
                    if pattern is not None and pattern.type == "identifier":
                        value = declarator.child_by_field_name("value") if const else None
                        declare(_text(pattern), value)
                    else:
                        for name in _names(pattern):
                            declare(name, None)
            elif statement.type in _DECLARES_NAME:
                declare(_text(statement.child_by_field_name("name")), None)
            elif statement.type == "import_statement":
                for name in _names(statement, skip=("string",)):
                    declare(name, None)
        self._declared[key] = out
        return out

    def canonical(self, node: ts.Node | None, depth: int = 0) -> str | None:
        """What `node` is, when it is one of Node's objects: `process`, `require`, `module`,
        `global` (`global`, `globalThis`) or `window` (`window`, `self`), directly, through
        `const` names (`const p = process`), or reached from another
        (`globalThis["pro" + "cess"]`, `module.require`, `process.mainModule`,
        `require("process")`)."""
        node = unparenthesized(node)
        if node is None or depth > MAX_FOLD_DEPTH:
            return None
        if node.type == "identifier":
            name = _text(node)
            if name in CANONICAL_NAMES:
                return name
            if name in NODE_GLOBALS:
                return "global"
            if name in BROWSER_GLOBALS:
                return "window"
            value = self.binding(node)
            return self.canonical(value, depth + 1) if value is not None else None
        if node.type in ("member_expression", "subscript_expression"):
            owner = self.canonical(node.child_by_field_name("object"), depth + 1)
            if owner is None:
                return None
            return reached(owner, self.key(node, depth + 1))
        if node.type == "call_expression":
            function = unparenthesized(node.child_by_field_name("function"))
            args = _arguments(node)
            if _creates_require(function):
                # `createRequire(import.meta.url)`, `module.createRequire(__filename)`: a
                # `require` of its own (fix loop F7, review of #6, R6-9)
                return "require"
            if (
                function is not None
                and len(args) == 1
                and self.canonical(function, depth + 1) == "require"
                and self.value(args[0], depth + 1) in ("process", "node:process")
            ):
                return "process"
        return None

    def key(self, access: ts.Node, depth: int = 0) -> str | None:
        """The property a member access (`x.key`) or subscript (`x["k" + "ey"]`) reads."""
        if access.type == "member_expression":
            return _text(access.child_by_field_name("property"))
        return self.value(access.child_by_field_name("index"), depth)


def _creates_require(function: ts.Node | None) -> bool:
    """`createRequire` called by its name, or as a property (`module.createRequire`,
    `require("module").createRequire`)."""
    if function is None:
        return False
    if function.type == "identifier":
        return _text(function) == "createRequire"
    if function.type == "member_expression":
        return _text(function.child_by_field_name("property")) == "createRequire"
    return False


def reached(owner: str, key: str | None) -> str | None:
    """What property `key` of the canonical object `owner` is, if it is one too."""
    if owner == "global" and key in CANONICAL_NAMES:
        return key
    if owner in ("global", "window") and key in NODE_GLOBALS:
        return owner
    if owner == "window" and key in BROWSER_GLOBALS:
        return "window"
    if owner == "module" and key == "require":
        return "require"
    if owner == "process" and key == "mainModule":
        return "module"
    return None


def _well_formed_fold(fold: Fold) -> Fold:
    value = _well_formed(fold.value)
    if value == fold.value:
        return fold
    return Fold(value, coded=((0, len(value)),) if fold.coded else ())


def _from_numbers(value: str) -> Fold:
    """Text decoded from numbers, all of it."""
    value = _well_formed(value)
    return Fold(value, coded=((0, len(value)),) if value else ())


def _maker(name: str, target: ts.Node | None) -> str:
    """The one of `CHARACTER_CALLS` that calling `name` of `target` is, or ""."""
    called = f"String.{name}"
    return called if called in CHARACTER_CALLS and _text(target) == "String" else ""


def _character(code: int | str | None, maker: str) -> str | None:
    """`maker(code)`, of `CHARACTER_CALLS`. `fromCodePoint` raises for what is no code point."""
    if not isinstance(code, int):
        return None
    if maker == "String.fromCodePoint":
        return chr(code) if 0 <= code <= 0x10FFFF else None
    return chr(code & 0xFFFF)


def _characters(codes: Sequence[int | str] | None, maker: str) -> Fold | None:
    """`maker(...codes)`, of `CHARACTER_CALLS`."""
    return None if codes is None else _text_of([_character(code, maker) for code in codes])


def _text_of(characters: Sequence[int | str | None] | None) -> Fold | None:
    """Characters made from numbers, joined; None unless every one is."""
    if characters is None:
        return None
    text = [c for c in characters if isinstance(c, str)]
    return _from_numbers("".join(text)) if len(text) == len(characters) else None


def _bytes(codes: list[int | str] | None) -> list[int | str] | None:
    """What a `Uint8Array` or a `Buffer` holds of `codes`: each cut to 8 bits."""
    if codes is None or not all(isinstance(c, int) for c in codes):
        return None
    return [int(c) & 0xFF for c in codes]


def _arguments(call: ts.Node) -> list[ts.Node]:
    arguments = call.child_by_field_name("arguments")
    if arguments is None or arguments.type != "arguments":
        return []
    return [c for c in arguments.named_children if c.type != "comment"]


def _integer(node: ts.Node | None) -> int | None:
    """An integer literal's value as JavaScript reads it: a double, so a literal past 2**53
    is rounded and one past the largest double is Infinity (0 to `String.fromCharCode`'s
    `ToUint16`); a legacy octal `0143` is 99. Decimal text is read with `float`, never
    `int`: `int` raises on over 4,300 digits (review of #6, R6-1: one such literal in any
    file failed Stage 3 for the whole run)."""
    node = unparenthesized(node)
    if node is None or node.type != "number":
        return None
    text = _text(node).replace("_", "")
    if not _INTEGER.fullmatch(text):
        return None
    if len(text) > 1 and text[0] == "0" and text[1] in "xXoObB":
        # powers of two: `int` has no digit limit for them, and the cost is linear
        value = int(text[2:], {"x": 16, "o": 8, "b": 2}[text[1].lower()])
    elif len(text) > 1 and text[0] == "0" and _LEGACY_OCTAL.fullmatch(text):
        value = int(text, 8)
    else:
        number = float(text)  # correctly rounded, as JavaScript's literal; any length
        return int(number) if math.isfinite(number) else 0
    if value.bit_length() <= 53:
        return value
    try:
        return int(float(value))
    except OverflowError:
        return 0  # Infinity


def _signed(node: ts.Node | None) -> int | None:
    """`_integer`, also with a minus before it."""
    node = unparenthesized(node)
    if node is None or node.type != "unary_expression":
        return _integer(node)
    if _text(node.child_by_field_name("operator")) != "-":
        return None
    value = _integer(node.child_by_field_name("argument"))
    return None if value is None else -value


MAX_NUMBERS: Final = 64  # items of a list `Folder._numbers` reads
MAX_CHAIN: Final = 16  # method calls of one chain it follows (`.map(...).reverse()...`)
_NUMERIC: Final = re.compile(r"\s*[0-9]{1,15}\s*")
_SAFE: Final = 1 << 53  # integers JavaScript holds exactly
_ARITHMETIC: Final = frozenset({"+", "-", "*", "/", "%", "**", "&", "|", "^", "<<", ">>", ">>>"})


def _number(value: int | str) -> int | None:
    """`Number(value)` when it is an integer: a decimal string (whitespace around it
    allowed, as JavaScript reads it) or an integer."""
    if isinstance(value, int):
        return value
    return int(value) if _NUMERIC.fullmatch(value) else None


def _int32(value: int) -> int:
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >= 1 << 31 else value


def _operate(operator: str, a: int, b: int) -> int | None:
    """`a <operator> b` for integers as JavaScript computes it, or None when the result isn't
    an exact integer within `_SAFE` (a division with a remainder, a negative power)."""
    if operator == "+":
        out = a + b
    elif operator == "-":
        out = a - b
    elif operator == "*":
        out = a * b
    elif operator in ("/", "%"):
        if b == 0:
            return None
        quotient = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)  # truncated
        if operator == "/":
            if quotient * b != a:
                return None
            out = quotient
        else:
            out = a - b * quotient  # the sign of the dividend, as `%` keeps it
    elif operator == "**":
        if b < 0 or b > 64 or abs(a) > _SAFE:
            return None
        out = a**b
    elif operator in ("&", "|", "^"):
        x, y = _int32(a), _int32(b)
        out = _int32(x & y if operator == "&" else x | y if operator == "|" else x ^ y)
    elif operator == "<<":
        out = _int32(_int32(a) << (b & 31))
    elif operator == ">>":
        out = _int32(a) >> (b & 31)
    else:  # `>>>`
        out = (a & 0xFFFFFFFF) >> (b & 31)
    return out if abs(out) < _SAFE else None


def _arithmetic(node: ts.Node | None, names: dict[str, int | str], depth: int = 0) -> int | None:
    """The integer constant arithmetic `node` computes, its free names given by `names`:
    integer literals, the names, parentheses, unary `-`, `+` and `~`, the binary operators of
    `_ARITHMETIC`, and `Number(x)`, `parseInt(x)`, `parseInt(x, 10)` of a value. A string is
    a number only where JavaScript makes it one (`Number`, unary `+`, `-`, `*`, ...; never `+`
    between two values). None for anything else."""
    node = unparenthesized(node)
    if node is None or depth > 32:
        return None
    kind = node.type
    if kind == "number":
        return _integer(node)
    if kind in ("identifier", "subscript_expression"):
        value = names.get(_text(node))
        return value if isinstance(value, int) else None
    if kind == "unary_expression":
        operator = _text(node.child_by_field_name("operator"))
        argument = node.child_by_field_name("argument")
        value = _value_of(argument, names, depth + 1)  # once: a second pass doubles the work
        if operator == "+":
            return None if value is None else _number(value)
        inner = _number(value) if isinstance(value, str) else value
        if inner is None:
            return None
        return -inner if operator == "-" else _int32(~inner) if operator == "~" else None
    if kind == "binary_expression":
        operator = _text(node.child_by_field_name("operator"))
        if operator not in _ARITHMETIC:
            return None
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        # Each operand once (a second pass per level made unfoldable nests exponential).
        # `-`, `*`, ... make a numeric string a number; `+` joins it.
        a = _operand(_value_of(left, names, depth + 1), operator)
        b = _operand(_value_of(right, names, depth + 1), operator)
        if a is None or b is None:
            return None
        return _operate(operator, a, b)
    if kind == "call_expression":
        function = _text(unparenthesized(node.child_by_field_name("function")))
        args = _arguments(node)
        radix = _integer(args[1]) if len(args) == 2 else 10
        if (
            function in ("Number", "parseInt")
            and args
            and len(args) <= (2 if function == "parseInt" else 1)
            and radix == 10
        ):
            value = _value_of(args[0], names, depth + 1)
            return None if value is None else _number(value)
    return None


def _operand(value: int | str | None, operator: str) -> int | None:
    """An operand of `operator`: an integer, or a numeric string where JavaScript makes one."""
    if isinstance(value, str):
        return None if operator == "+" else _number(value)
    return value


def _value_of(
    node: ts.Node | None, names: dict[str, int | str], depth: int = 0
) -> int | str | None:
    """A free name's value, `x.trim()` of one, or the integer arithmetic of `node`. `depth`
    carries `_arithmetic`'s, so the cap holds through both."""
    node = unparenthesized(node)
    if node is None or depth > 32:
        return None
    if node.type in ("identifier", "subscript_expression"):  # `codes[i]`: `Folder._loop`
        return names.get(_text(node))
    if node.type == "call_expression" and not _arguments(node):
        function = unparenthesized(node.child_by_field_name("function"))
        if (
            function is not None
            and function.type == "member_expression"
            and _text(function.child_by_field_name("property")) == "trim"
        ):
            inner = _value_of(function.child_by_field_name("object"), names, depth + 1)
            return inner.strip() if isinstance(inner, str) else inner
    return _arithmetic(node, names, depth)


def _mapped(function: ts.Node, item: int | str) -> int | str | None:
    """`function(item)` for a `.map` callback: `Number`, or an arrow function of one
    parameter whose body (an expression, or a block that only returns one) is `_value_of` it."""
    function_node = unparenthesized(function)
    if function_node is None:
        return None
    if function_node.type == "identifier":
        return _number(item) if _text(function_node) == "Number" else None
    if function_node.type != "arrow_function":
        return None
    parameter = function_node.child_by_field_name("parameter")
    if parameter is None:
        parameters = function_node.child_by_field_name("parameters")
        named = [c for c in parameters.named_children if c.type != "comment"] if parameters else []
        if len(named) != 1 or named[0].type != "identifier":
            return None
        parameter = named[0]
    if parameter.type != "identifier":
        return None
    body = function_node.child_by_field_name("body")
    if body is not None and body.type == "statement_block":
        statements = [c for c in body.named_children if c.type != "comment"]
        if len(statements) != 1 or statements[0].type != "return_statement":
            return None
        returned = [c for c in statements[0].named_children if c.type != "comment"]
        body = returned[0] if len(returned) == 1 else None
    return _value_of(body, {_text(parameter): item})


# What `_codes` reads a list from, and the calls that copy one.
_LISTS: Final = frozenset({"array", "identifier", "call_expression", "new_expression"})
_LIST_COPIES: Final = frozenset({"Uint8Array.from", "Buffer.from", "Array.from"})
# What adds to a text: `text += ...`, `text = text + ...` (`_addition`).
_ADDITIONS: Final = frozenset({"augmented_assignment_expression", "assignment_expression"})
MAX_MAPPER_NODES: Final = 32  # nodes of a decoder's body searched for a key's name
MAX_HELPER_STATEMENTS: Final = 4  # `let s = ""; for (...) s += ...; return s`


def _parameters(
    function: ts.Node, *, any_body: bool = False
) -> tuple[tuple[str, ...], ts.Node] | None:
    """The parameters, all plain names and at least one, and the body of a function. Of a body
    that is a block, the expression it returns when that is all it does; with `any_body`, the
    block."""
    if function.type not in FUNCTION_NODES:
        return None
    alone = function.child_by_field_name("parameter")
    listed = function.child_by_field_name("parameters")
    given = [alone] if alone is not None else listed.named_children if listed is not None else []
    names = []
    for parameter in given:
        if parameter.type == "comment":
            continue
        if parameter.type == "required_parameter":  # TypeScript: `(codes: number[])`
            parameter = parameter.child_by_field_name("pattern") or parameter
        if parameter.type != "identifier":
            return None
        names.append(_text(parameter))
    body = function.child_by_field_name("body")
    if not names or body is None:
        return None
    if body.type == "statement_block" and not any_body:
        only = _only_child(body)
        returned = only.named_children if only and only.type == "return_statement" else []
        if len(returned) != 1:
            return None
        body = returned[0]
    return tuple(names), body


def _only_child(block: ts.Node) -> ts.Node | None:
    children = [c for c in block.named_children if c.type != "comment"]
    return children[0] if len(children) == 1 else None


def _same_node(a: ts.Node, b: ts.Node | None) -> bool:
    return b is not None and a.id == b.id


def _counted(loop: ts.Node, body: ts.Node) -> str | None:
    """`codes[i]` as `body` writes it, when `loop` counts `i` up from 0 by one."""
    start = loop.child_by_field_name("initializer")
    declared = [c for c in start.named_children if c.type == "variable_declarator"] if start else []
    if not declared or _integer(declared[0].child_by_field_name("value")) != 0:
        return None
    counter = _text(declared[0].child_by_field_name("name"))
    condition = _text(loop.child_by_field_name("condition")).replace(" ", "")
    step = _text(loop.child_by_field_name("increment")).replace(" ", "")
    if not condition.startswith(counter + "<"):  # also `i <= codes.length - 1`
        return None
    if step not in (f"{counter}++", f"++{counter}", f"{counter}+=1"):
        return None
    stack, visited = [body], 0
    while stack and visited < MAX_MAPPER_NODES:
        node = stack.pop()
        visited += 1
        if node.type == "subscript_expression":
            return _text(node) if _text(node.child_by_field_name("index")) == counter else None
        stack.extend(node.named_children)
    return None


def _subscripted(body: ts.Node, text: str) -> ts.Node | None:
    """The list of the subscript `body` writes as `text` (`_counted`)."""
    stack, visited = [body], 0
    while text and stack and visited < MAX_MAPPER_NODES:
        node = stack.pop()
        visited += 1
        if node.type == "subscript_expression":
            return node.child_by_field_name("object")
        stack.extend(node.named_children)
    return None


def _appended(node: ts.Node | None, name: str) -> ts.Node | None:
    """What `name + ...` adds to `name`."""
    node = unparenthesized(node)
    if node is None or node.type != "binary_expression":
        return None
    if _text(node.child_by_field_name("operator")) != "+":
        return None
    return node.child_by_field_name("right") if _is_name(node, name) else None


def _addition(node: ts.Node) -> ts.Node | None:
    """What `text += ...` or `text = text + ...` adds to `text`."""
    right = node.child_by_field_name("right")
    if node.type == "augmented_assignment_expression":
        return right if _text(node.child_by_field_name("operator")) == "+=" else None
    left = node.child_by_field_name("left")
    if left is None or left.type != "identifier":
        return None
    return _appended(right, _text(left))


def _is_name(node: ts.Node, name: str) -> bool:
    """Whether the left side of `node` is the name `name`."""
    left = node.child_by_field_name("left")
    return left is not None and left.type == "identifier" and _text(left) == name


def _added(statement: ts.Node, name: str) -> ts.Node | None:
    """The `name += ...` (`_addition`) that is all a loop statement does."""
    node: ts.Node | None = statement
    for _ in range(MAX_CHAIN):
        if node is None:
            return None
        if node.type in _ADDITIONS:
            return node if _is_name(node, name) else None
        if node.type in ("for_statement", "for_in_statement"):
            node = node.child_by_field_name("body")
        elif node.type in ("expression_statement", "statement_block"):
            node = _only_child(node)
        else:
            return None
    return None


def _base64(text: str) -> bytes | None:
    """Base64 (or base64url) as `atob` and `Buffer.from` read it, or None if it isn't."""
    cleaned = _WHITESPACE.sub("", text).replace("-", "+").replace("_", "/").rstrip("=")
    if not _BASE64.fullmatch(cleaned) or len(cleaned) % 4 == 1:
        return None
    return base64.b64decode(cleaned + "=" * (-len(cleaned) % 4))


def _hex(text: str) -> bytes | None:
    return bytes.fromhex(text) if _HEX.fullmatch(text) else None


def _split(whole: Fold, separator: str) -> list[Fold] | None:
    """`whole.value.split(separator)` as JavaScript splits (`""`: each character). Each
    piece's verbatim span is a binary search (`Fold.part`)."""
    if separator == "":
        if len(whole.value) > MAX_LIST:
            return None
        return [whole.part(i, i + 1) for i in range(len(whole.value))]
    pieces: list[Fold] = []
    start = 0
    while True:
        end = whole.value.find(separator, start)
        if end == -1:
            pieces.append(whole.part(start, len(whole.value)))
            return pieces
        pieces.append(whole.part(start, end))
        if len(pieces) > MAX_LIST:
            return None
        start = end + len(separator)


def _declared_by(initializer: ts.Node | None) -> set[str]:
    """The names a `for` statement's initializer declares: not those its values use, as in `for
    (let i = 0, n = codes.length; ...)`."""
    if initializer is None or initializer.type not in (
        "lexical_declaration",
        "variable_declaration",
    ):
        return _names(initializer)
    return {
        name
        for declarator in initializer.named_children
        if declarator.type == "variable_declarator"
        for name in _names(declarator.child_by_field_name("name"))
    }


def _names(node: ts.Node | None, skip: tuple[str, ...] = ()) -> set[str]:
    """The names a pattern or parameter list binds (over-approximated: a default value's names
    count too, which only ever stops a fold)."""
    if node is None:
        return set()
    out = set()
    stack = [node]
    while stack:
        current = stack.pop()
        if current.type in ("identifier", "shorthand_property_identifier_pattern"):
            out.add(_text(current))
        elif current.type not in skip:
            stack.extend(current.named_children)
    return out
