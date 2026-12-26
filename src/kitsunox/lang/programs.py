"""Which file names a JavaScript file runs as a program or copies elsewhere (Stage 3, extractor
v18; step 4 W21c).

A dropper that ships its program inside the package runs it from there, or copies it to a
path of its own first: `spawn(path.join(__dirname, "scripts", "decryptor"))`,
`copyFileSync(join(__dirname, "lib", "Base64Decode.ts"), join(appData, "chrome.exe"))` then
`execFile(...)`. `program_uses` lists, per call, the strings that may make up the path it
is given:

- **`run`**: the arguments of a command runner (`exec`, `execSync`, `execFile`,
  `execFileSync`, `spawn`, `spawnSync`, `execa`, `execaSync`, `execaCommand`,
  `execaCommandSync`): the program, its arguments and its options (a path handed to the child
  in its environment: `react-query-core-utils`' `GHOST_DECRYPTOR: path.join(__dirname,
  "decryptor")`, given to a payload the file decrypts and starts);
- **`copy`**: the source (first) argument of a copy or move (`copyFile`, `copyFileSync`, `cp`,
  `cpSync`, `copy`, `copySync`, `rename`, `renameSync`, `move`, `moveSync`), or the path a
  `readFile`/`readFileSync` call reads inside the data argument of a file write
  (`writeFileSync(dest, readFileSync(src))`).

The strings are the literals in the argument (string and template text), with a variable
followed to the values the file gives it (`const`/`let`/`var` and assignments, `MAX_HOPS`
deep); `__dirname`, `__filename`, `import.meta` and `process.cwd()` (install code runs in the
package's directory; fix loop F4) stand for the package's own directory and are kept as the
marker `PACKAGE_DIR`. A runner or copy call is found by its callee's name, and since fix loop F4
(R8-12, `lang.callee`) also through an alias (`const run = cp.spawn`, `{ spawn: run }`), a
constant subscript (`cp["spawn"]`) or an indirect call (`(0, cp.spawn)`). Identifiers written
with escapes (`f\u0073.copyFileSync(m\u006fdelFilePath, ...)`, `llm-oracle`) are read as
JavaScript reads them. Stage 3's `code.shipped-exe-run` compares the strings with the paths of
the programs the package ships. Nothing runs: tree-sitter parses the file.

Since extractor v32 (`code.disguised-process`) each use also has a **target**: for a copy, the
strings of the path it writes (a copy's or move's second argument, a write's first); for a
run, the strings of its first argument (the program, or the command line). Two more shapes
are read, with the kind of their own so that `code.shipped-exe-run` sees what it saw:

- **`fork`**: `child_process.fork` (a module run by Node, or by the program its `execPath`
  option names), read like a runner;
- **`stream`**, a stream copy: `createReadStream(src).pipe(createWriteStream(dest))` and
  `pipeline(createReadStream(src), ..., createWriteStream(dest))`, the stream held in a name
  or not, read only in a file whose words hold both `createReadStream` and
  `createWriteStream` (`lang.words`).

A copy is listed when its source or its target holds a string; in a file with a copy whose
target holds one, a run or fork whose arguments hold no string is listed too (it may start
what was copied: `spawn(exe)`). The uses listed before v32 (a run or copy whose source holds
a string) come first under the file's cap (`javascript.MAX_PROGRAM_USES`), so they are the
same as before.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from functools import cache
from typing import Final, NamedTuple

import tree_sitter as ts

from kitsunox.lang.at_load import COMMAND_RUNNERS, load_reach
from kitsunox.lang.callee import aliases, callee_name
from kitsunox.lang.cursor import cursor, joint_matches
from kitsunox.lang.words import root_words
from kitsunox.lang.work import Work

COPY_CALLS: Final = frozenset(
    {
        "copyFile", "copyFileSync", "cp", "cpSync", "copy", "copySync", "rename", "renameSync",
        "move", "moveSync",
    }
)  # fmt: skip
WRITE_CALLS: Final = frozenset(
    {"writeFile", "writeFileSync", "outputFile", "outputFileSync", "appendFile", "appendFileSync"}
)
READ_CALLS: Final = frozenset({"readFile", "readFileSync"})
FORK_CALLS: Final = frozenset({"fork"})  # extractor v32
STREAM_CALLS: Final = frozenset({"pipe", "pipeline"})  # extractor v32: stream copies
_READ_STREAM: Final = frozenset({"createReadStream"})
_WRITE_STREAM: Final = frozenset({"createWriteStream"})
_COPIES: Final = frozenset({"copy", "stream"})
PACKAGE_DIR: Final = "<package>"
MAX_HOPS: Final = 2  # variables followed from an argument
MAX_STRINGS: Final = 32  # strings kept per call
MAX_STRING_CHARS: Final = 200
MAX_VALUES: Final = 8  # values one variable is given that are followed
_PACKAGE_NAMES: Final = frozenset({"__dirname", "__filename"})
_CALLED: Final = COMMAND_RUNNERS | FORK_CALLS | COPY_CALLS | WRITE_CALLS
_CALLS_QUERY: Final = """
(call_expression
  function: [(identifier) @name (member_expression property: (property_identifier) @name)]) @call
(call_expression function: [(subscript_expression) (parenthesized_expression)] @function) @call
"""
_VALUES_QUERY: Final = """
(variable_declarator name: (identifier) @name value: (_) @value)
(assignment_expression left: (identifier) @name right: (_) @value)
"""


@cache
def _queries(language: ts.Language) -> tuple[ts.Query, ts.Query]:
    return ts.Query(language, _CALLS_QUERY), ts.Query(language, _VALUES_QUERY)


def _text(node: ts.Node | None) -> str:
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", errors="replace")


_ESCAPE: Final = re.compile(r"\\u(?:\{([0-9a-fA-F]{1,6})\}|([0-9a-fA-F]{4}))")


def _name(node: ts.Node | None) -> str:
    """An identifier's name as JavaScript reads it: `\\u0073` is `s`."""
    text = _text(node)
    if "\\" not in text:
        return text
    return _ESCAPE.sub(lambda m: _char(int(m.group(1) or m.group(2), 16)), text)


def _char(code: int) -> str:
    return chr(code) if code <= 0x10FFFF else "?"


class ProgramCall(NamedTuple):
    """One call `program_uses` lists (module docstring). `primary`: listed before extractor
    v32 too (a run or a call-copy whose source holds a string), kept first under a cap."""

    kind: str
    strings: tuple[str, ...]
    target: tuple[str, ...]
    node: ts.Node
    at_load: bool
    primary: bool


def program_uses(
    root: ts.Node, language: ts.Language, work: Work | None = None
) -> Iterator[ProgramCall]:
    """Each call that runs, forks or copies a path the file names (module docstring), with
    the strings its path (a run's arguments, a copy's source) may be made of, its target's
    strings, and whether it runs when the file is loaded, in source order. `work`: the nodes
    the arguments' walks may visit (`lang.work`); once it is spent no more calls are read
    (`work.exhausted` says so)."""
    work = work if work is not None else Work(root.end_byte)
    calls_query, values_query = _queries(language)
    # (kind, call, the node of its strings, of its target, read before v32)
    found: list[tuple[str, ts.Node, ts.Node | None, ts.Node | None, bool]] = []
    streams: list[tuple[ts.Node, ts.Node, ts.Node]] = []  # (call, read side, write side)
    named = aliases(root, language, _CALLED)
    words = None
    for _, match in joint_matches("program_calls", calls_query, root, language):
        call = match["call"][0]
        if "name" in match:
            name = _name(match["name"][0])
            if match["name"][0].type == "identifier":
                name = named.get(name, name)
        else:  # fix loop F4 (R8-12): `cp["spawn"](...)`, `(0, cp.spawn)(...)`
            name = callee_name(match["function"][0]) or ""
        name = name.rstrip("0123456789")  # bundlers number imports
        arguments = call.child_by_field_name("arguments")
        given = [c for c in arguments.named_children if c.type != "comment"] if arguments else []
        if not given:
            continue
        if name in COMMAND_RUNNERS:
            found.append(("run", call, arguments or given[0], given[0], True))
        elif name in FORK_CALLS:
            found.append(("fork", call, arguments or given[0], given[0], False))
        elif name in COPY_CALLS:
            found.append(("copy", call, given[0], given[1] if len(given) > 1 else None, True))
        elif name in WRITE_CALLS and len(given) > 1 and (read := _read_call(given[1], work)):
            found.append(("copy", call, read, given[0], True))
        elif name in STREAM_CALLS:
            if words is None:
                index, _ = root_words(root)
                words = bool(index.get(b"createReadStream")) and bool(
                    index.get(b"createWriteStream")
                )
            if not words:
                continue
            if name == "pipe":
                callee = call.child_by_field_name("function")
                read_side = (
                    callee.child_by_field_name("object")
                    if callee is not None and callee.type == "member_expression"
                    else None
                )
                if read_side is not None:
                    streams.append((call, read_side, given[0]))
            else:
                streams.extend((call, given[0], later) for later in given[1:])
    if not (found or streams) or work.exhausted:
        return
    values: dict[str, list[ts.Node]] = {}
    for _, match in cursor(values_query).matches(root):
        listed = values.setdefault(_name(match["name"][0]), [])
        if len(listed) < MAX_VALUES:
            listed.append(match["value"][0])
    piped: set[int] = set()
    for call, read_side, write_side in streams:
        if call.id in piped:
            continue  # `pipeline(...)`: its first write stream
        written = _stream_path(write_side, _WRITE_STREAM, values, MAX_HOPS, work)
        if written is None:
            continue
        if (read := _stream_path(read_side, _READ_STREAM, values, MAX_HOPS, work)) is not None:
            piped.add(call.id)
            found.append(("stream", call, read, written, False))
    if work.exhausted:
        return
    held: dict[tuple[int, int], tuple[str, ...]] = {}

    def strings_of(node: ts.Node | None) -> tuple[str, ...]:
        return () if node is None else _distinct(_strings(node, values, MAX_HOPS, held, work))

    found.sort(key=lambda f: f[1].start_byte)
    # Copies' targets first: a run whose arguments hold no string is listed only beside one.
    targets = {id(f): strings_of(f[3]) for f in found if f[0] in _COPIES}
    copied = any(_named(t) for t in targets.values())
    runs: Callable[[ts.Node], bool] | None = None
    for item in found:
        kind, call, source, target_node, before = item
        strings = strings_of(source)
        target = targets[id(item)] if kind in _COPIES else strings_of(target_node)
        if work.exhausted:
            return
        primary = before and _named(strings)
        if primary or (_named(target) if kind in _COPIES else _named(strings) or copied):
            runs = runs or load_reach(root, language)
            yield ProgramCall(kind, strings, target, call, runs(call), primary)


def _named(strings: Sequence[str]) -> bool:
    """Whether a path's strings hold a string other than the package's directory."""
    return any(s != PACKAGE_DIR for s in strings)


def _stream_path(
    node: ts.Node, names: frozenset[str], values: dict[str, list[ts.Node]], hops: int, work: Work
) -> ts.Node | None:
    """The path argument of a `names` call (`createReadStream`, `createWriteStream`) in
    `node`, or in what a name in it holds (`hops` deep), or None (also once `work` is
    spent)."""
    stack = [node]
    while stack and work.spend():
        current = stack.pop()
        kind = current.type
        if kind in ("function_expression", "arrow_function", "function", "class"):
            continue
        if kind == "identifier":
            if hops > 0:
                for value in values.get(_name(current), ()):
                    if (found := _stream_path(value, names, values, hops - 1, work)) is not None:
                        return found
            continue
        if kind == "call_expression":
            callee = current.child_by_field_name("function")
            name = _name(
                callee.child_by_field_name("property")
                if callee is not None and callee.type == "member_expression"
                else callee
            )
            arguments = current.child_by_field_name("arguments")
            given = (
                [c for c in arguments.named_children if c.type != "comment"] if arguments else []
            )
            if name in names and given:
                return given[0]
        stack.extend(reversed(current.named_children))
    return None


def _read_call(node: ts.Node, work: Work) -> ts.Node | None:
    """The path argument of a `readFile`/`readFileSync` call in `node` (the data a write is
    given), or None (also once `work` is spent)."""
    stack = [node]
    while stack and work.spend():
        current = stack.pop()
        if current.type == "call_expression":
            callee = current.child_by_field_name("function")
            name = _text(
                callee.child_by_field_name("property")
                if callee is not None and (callee.type == "member_expression")
                else callee
            )
            arguments = current.child_by_field_name("arguments")
            if name in READ_CALLS and arguments is not None and arguments.named_children:
                return arguments.named_children[0]
        stack.extend(reversed(current.named_children))
    return None


def _distinct(strings: Iterable[str]) -> tuple[str, ...]:
    """The first `MAX_STRINGS` distinct strings of `strings`, in order (the rest are not
    drawn)."""
    out: dict[str, None] = {}
    for string in strings:
        out.setdefault(string, None)
        if len(out) >= MAX_STRINGS:
            break
    return tuple(out)


def _strings(
    node: ts.Node,
    values: dict[str, list[ts.Node]],
    hops: int,
    held: dict[tuple[int, int], tuple[str, ...]],
    work: Work,
) -> Iterator[str]:
    """The strings in `node`, in order: string and template text (cut at
    `MAX_STRING_CHARS`), `PACKAGE_DIR` for the package's own directory, and the strings of the
    values a variable is given (`hops` deep). Fix loop F2 (R8-6): what a value gives is read
    once per value and hop count, as its first `MAX_STRINGS` distinct strings (`held`; the
    first `MAX_STRINGS` distinct strings of a call's argument are among them, in the same
    order), and each node visited counts against `work`: `x = [y, y, ...]` with `y =
    [__dirname, ...]` drew every string of every `y` again for each call."""
    stack = [node]
    while stack:
        current = stack.pop()
        if not work.spend():
            return
        kind = current.type
        if kind == "string":
            yield _text(current)[1:-1][:MAX_STRING_CHARS]
            continue
        if kind == "string_fragment":
            yield _text(current)[:MAX_STRING_CHARS]
            continue
        if kind == "identifier":
            name = _name(current)
            if name in _PACKAGE_NAMES:
                yield PACKAGE_DIR
            elif hops > 0:
                for value in values.get(name, ()):
                    if not (value.start_byte <= current.start_byte < value.end_byte):
                        key = (value.id, hops - 1)
                        if key not in held:
                            held[key] = _distinct(_strings(value, values, hops - 1, held, work))
                        if not work.spend(len(held[key])):
                            return
                        yield from held[key]
            continue
        if kind == "meta_property":  # `import.meta.url`, `import.meta.dirname`
            yield PACKAGE_DIR
            continue
        if kind in ("function_expression", "arrow_function", "function", "class"):
            continue
        if kind in ("call_expression", "new_expression"):  # the callee names no path
            if _text(current.child_by_field_name("function")) == "process.cwd":
                # Install code runs in the package's directory (fix loop F4, R8-12).
                yield PACKAGE_DIR
                continue
            arguments = current.child_by_field_name("arguments")
            stack.extend(reversed(arguments.named_children) if arguments is not None else ())
            continue
        stack.extend(reversed(current.named_children))
