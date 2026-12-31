"""Where a program restarts itself out of sight and names the machine and its user to a fixed
server (Stage 3, decision 0058).

`agentpost-cache-check` and `agentpost-review-cache` 0.0.1 (removed by npm) are two files with the
same program: it prints one harmless line, starts itself again detached and with its output
ignored, and the copy sends the host name and the user name to the author's server. Nothing runs
at install or when the package is loaded, so `code.load-exfil` has nothing to read.

`beacons` asks three things of one file:

- it **starts itself again** (`_restarts`): a `spawn`, `fork` or `execFile` whose options have
  `detached: true` and `stdio: "ignore"` (also an array of only that), given the file's own path
  (`SELF`), written in the call or held by a name it uses, `NAME_DEPTH` names deep;
- `lang.taint.exfils` follows a read of the **host name and** one of the **user** (`REQUIRED`)
  into the **same request**. One of them alone is what a command-line tool sends to name a device
  when it logs in: 14 ordinary tools of 55,000 packages do that and start themselves detached;
- the request has a **fixed outside host** (`lang.engagement.fixed_hosts`, or a `host` option), also
  as the default of a setting (`process.env.X || "https://..."`).

The three words of `HINTS` are looked for first, so nearly every file costs three searches of its
text. Not seen: the worker in a file of its own, one identity alone, an identity read through a
shell command or `process.env.USER`, the two names in two requests, the file named by a path
written out (`require.resolve("./index.js")`: a file is read without its own name), output that is
piped and never read instead of ignored. Nothing runs: tree-sitter parses the file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

import tree_sitter as ts

from kitsunox.lang.engagement import _URL_HOST, LOCAL_HOST, fixed_hosts
from kitsunox.lang.fold import Folder
from kitsunox.lang.nodes import node_text
from kitsunox.lang.taint import MAX_TAINT_BYTES, _arguments, _callee, _Names, _Words, exfils
from kitsunox.lang.words import root_words

_text = node_text

HINTS: Final = (b"detached", b"hostname", b"userInfo")
REQUIRED: Final = ("identity:hostname", "identity:userInfo")
STARTERS: Final = frozenset({"spawn", "fork", "execFile"})
# The running file's own path.
SELF: Final = re.compile(
    r"(?<![\w$.])__filename\b|\bimport\.meta\.(?:url|filename)\b"
    r"|\bprocess\.argv(?:\[\s*1\s*\]|\.slice\(\s*1\s*\))"
    r"|\brequire\.main\.filename\b"
)
MAX_STARTS: Final = 64  # mentions of `detached` read in one file
NAME_DEPTH: Final = 2
MAX_NAMES: Final = 16  # names of one start's arguments looked up
_TRUE: Final = frozenset({"true", "!0", "1"})
_HOST_OPTION: Final = re.compile(r"\bhost(?:name)?: \"([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\"")


@dataclass(frozen=True)
class BeaconFlow:
    """The call that starts the file again, the request that names the machine and its user,
    and the fixed host it goes to."""

    start: ts.Node
    sink: ts.Node
    host: str


def beacons(root: ts.Node, content: bytes, language: str, grammar: ts.Language) -> list[BeaconFlow]:
    """Every such request of a file that starts itself again (module docstring)."""
    if len(content) > MAX_TAINT_BYTES or not all(hint in content for hint in HINTS):
        return []
    start = _restarts(root)
    if start is None:
        return []
    named: dict[int, set[str]] = {}
    sinks: dict[int, tuple[ts.Node, str]] = {}
    for flow in exfils(root, content, language, grammar):
        named.setdefault(flow.sink.start_byte, set()).add(flow.kind)
        sinks[flow.sink.start_byte] = flow.sink, flow.destination
    folder = Folder()
    out = []
    for at in sorted(sinks):
        if not named[at].issuperset(REQUIRED):
            continue
        sink, destination = sinks[at]
        hosts = [
            *_HOST_OPTION.findall(destination),
            *fixed_hosts(sink, root, content, folder),
            *_const_hosts(sink, folder),
        ]
        outside = [h for h in hosts if not LOCAL_HOST.search(h)]
        if outside:
            out.append(BeaconFlow(start, sink, outside[0]))
    return out


def _const_hosts(sink: ts.Node, folder: Folder) -> list[str]:
    """The URL hosts written in the `const` a request's first argument names. `fixed_hosts` finds a
    name by its text, so not one of a letter or two (`const u = new URL("https://...")`), which a
    minifier gives to many things; this one is found by its scope."""
    value = next(iter(_arguments(sink)), None)
    for _ in range(NAME_DEPTH):
        if value is None or value.type != "identifier":
            break
        value = folder.binding(value)
    return [host.lower() for host in _URL_HOST.findall(_text(value))]


def _restarts(root: ts.Node) -> ts.Node | None:
    """The first call that starts the file again, detached and silent (module docstring)."""
    names = _Names(_Words(), root)
    for start in root_words(root)[0].get(b"detached")[:MAX_STARTS]:
        key = root.descendant_for_byte_range(start, start + len(b"detached"))
        options = _options(key, names)
        if options is None:
            continue
        for call in _calls_given(options, names, root):
            if _callee(call)[1] in STARTERS and _gives_itself(call, names):
                return call
    return None


def _options(key: ts.Node | None, names: _Names) -> ts.Node | None:
    """The object literal with `detached: true` (at `key`, or `{ detached }` of a name that is
    true) and an ignored `stdio`."""
    if key is not None and key.type == "string_fragment":
        key = key.parent
    parent = key.parent if key is not None else None
    if key is None or parent is None:
        return None
    if key.type == "shorthand_property_identifier":
        options: ts.Node | None = parent
        values = [value for _, value, _ in names.bindings(_text(key))]
    else:
        options = parent.parent if parent.type == "pair" else None
        values = [parent.child_by_field_name("value")]
    if options is None or not any(_text(v).replace(" ", "") in _TRUE for v in values):
        return None
    for entry in options.named_children:
        if entry.type == "pair" and _plain(entry.child_by_field_name("key")) == "stdio":
            return options if _ignored(entry.child_by_field_name("value")) else None
    return None


def _ignored(stdio: ts.Node | None) -> bool:
    if stdio is None:
        return False
    items = stdio.named_children if stdio.type == "array" else [stdio]
    return bool(items) and all(_plain(item) == "ignore" for item in items)


def _plain(node: ts.Node | None) -> str:
    return _text(node).strip("\"'`")


def _calls_given(options: ts.Node, names: _Names, root: ts.Node) -> list[ts.Node]:
    """The calls `options` is an argument of, directly or through the name it is given."""
    holder = options.parent
    if holder is None:
        return []
    if holder.type == "arguments":
        return [holder.parent] if holder.parent is not None else []
    if holder.type != "variable_declarator" or names.index is None:
        return []
    word = _text(holder.child_by_field_name("name")).encode()
    calls = []
    for start in names.index.of(root).get(word)[:MAX_STARTS]:
        use = root.descendant_for_byte_range(start, start + len(word))
        given = use.parent if use is not None else None
        if given is not None and given.type == "arguments" and given.parent is not None:
            calls.append(given.parent)
    return calls


def _gives_itself(call: ts.Node, names: _Names) -> bool:
    """Whether an argument of `call` names the file itself (`SELF`), or a name that does."""
    values, seen = _arguments(call), set[str]()
    for _ in range(NAME_DEPTH + 1):
        if any(SELF.search(_text(value)) for value in values):
            return True
        used = [name for value in values for name in _identifiers(value)]
        fresh = [name for name in dict.fromkeys(used) if name not in seen][:MAX_NAMES]
        seen.update(fresh)
        bound = [value for name in fresh for _, value, _ in names.bindings(name)]
        values = [value for value in bound if value is not None]
    return False


def _identifiers(node: ts.Node) -> list[str]:
    out, stack, visited = [], [node], 0
    while stack and visited < 8 * MAX_NAMES:
        current = stack.pop()
        visited += 1
        if current.type == "identifier":
            out.append(_text(current))
        stack.extend(current.named_children)
    return out
