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
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from functools import cache
from typing import Final

import tree_sitter as ts

from kitsunox.lang.at_load import COMMAND_RUNNERS, load_reach
from kitsunox.lang.callee import aliases, callee_name
from kitsunox.lang.cursor import cursor, joint_matches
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
PACKAGE_DIR: Final = "<package>"
MAX_HOPS: Final = 2  # variables followed from an argument
MAX_STRINGS: Final = 32  # strings kept per call
MAX_STRING_CHARS: Final = 200
MAX_VALUES: Final = 8  # values one variable is given that are followed
_PACKAGE_NAMES: Final = frozenset({"__dirname", "__filename"})
_CALLED: Final = COMMAND_RUNNERS | COPY_CALLS | WRITE_CALLS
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


def program_uses(
    root: ts.Node, language: ts.Language, work: Work | None = None
) -> Iterator[tuple[str, tuple[str, ...], ts.Node, bool]]:
    """Each call that runs or copies a path the file names (module docstring), as (kind, the
    strings its path may be made of, the call, whether it runs when the file is loaded), in
    source order. A call whose path holds no string gives nothing. `work`: the nodes the
    arguments' walks may visit (`lang.work`); once it is spent no more calls are read
    (`work.exhausted` says so)."""
    work = work if work is not None else Work(root.end_byte)
    calls_query, values_query = _queries(language)
    found: list[tuple[str, ts.Node, ts.Node]] = []
    named = aliases(root, language, _CALLED)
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
            found.append(("run", call, arguments or given[0]))
        elif name in COPY_CALLS:
            found.append(("copy", call, given[0]))
        elif name in WRITE_CALLS and len(given) > 1 and (read := _read_call(given[1], work)):
            found.append(("copy", call, read))
    if not found or work.exhausted:
        return
    values: dict[str, list[ts.Node]] = {}
    for _, match in cursor(values_query).matches(root):
        listed = values.setdefault(_name(match["name"][0]), [])
        if len(listed) < MAX_VALUES:
            listed.append(match["value"][0])
    runs: Callable[[ts.Node], bool] | None = None
    held: dict[tuple[int, int], tuple[str, ...]] = {}
    for kind, call, argument in sorted(found, key=lambda f: f[1].start_byte):
        strings = _distinct(_strings(argument, values, MAX_HOPS, held, work))
        if work.exhausted:
            return
        if any(s != PACKAGE_DIR for s in strings):
            runs = runs or load_reach(root, language)
            yield kind, strings, call, runs(call)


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
