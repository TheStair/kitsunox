"""Package files that run as JavaScript under another name (step 4 W8).

Stage 3 parses a file by its name (`lang.javascript.language_for`): `.js`, `.cjs`, `.mjs`,
`.jsx`, `.ts` and their kin. Node doesn't ask. `require("./s.css")` runs `s.css` as
CommonJS (an extension Node has no loader for is JavaScript), `node setup.foo` runs
`setup.foo`, and a bundler parses an import it has no loader for as JavaScript too. So a
payload named `.css`, `.foo` or nothing at all ran unread: two of the polyglot probes of step 4
(JS named `.css`, JS named `.foo`) passed every rule, and no file-type check can see them,
since they are text under text names.

`code_files` lists those files, with the grammar to parse them:

- a file an install hook or a `binding.gyp` command runs with `node` (`node ./setup.foo`, also
  `-r`/`--require`/`--import`/`--loader` preloads), or names as the command itself when its
  first line is a `node` shebang (`./scripts/setup`);
- a file `package.json` names as what loading the package by its name runs (`main`, `module`,
  `browser`, the root of `exports`): `require("pkg")` runs it whatever its name. A subpath
  export (`"./llms.txt"`, `"./styles.css"`, `"./opencode.d.ts"`) is a file a consumer asks
  for by path, almost always as data, so it is not one;
- a file that any code of the package (its JavaScript and TypeScript files, inline hook code,
  and the files above, in turn) loads by a constant relative specifier that names exactly that
  file (`FileCapabilities.local_loads`: `require`, `import()`, `import`, `export ... from`).

Not code: JSON (`.json` is parsed as data), native addons (`.node`), WebAssembly (`.wasm`;
these three as written: Node's extension table is case-sensitive), content a binary format
starts (`_binary_data`; since fix loop F7 not content that only looks binary), and a
specifier with a query when no file has that name (`./x.css?raw` is a bundler's raw import;
Node's CommonJS loads `./p#1` as it is). Type declarations
(`.d.ts`) are parsed as TypeScript. Flagging by extension alone was rejected: in step 4's
1,454-tarball sample, 37 tarballs have JavaScript markers under other extensions, and 12 in
files without one (CLI launchers). At most `MAX_CODE_FILES` such files a version.

The loads come from Stage 3's cached per-file results (`Loads`), so finding these files parses
nothing twice. Stage 2 and the funnel keep reading code by its name.
"""

from __future__ import annotations

import posixpath
import re
import shlex
from collections.abc import Callable, Mapping, Sequence
from typing import Final

from kitsunox.ecosystems.npm.entry import entry_specifiers
from kitsunox.ecosystems.npm.gyp import gyp_commands
from kitsunox.ecosystems.npm.install import (
    GYP_INLINE,
    INLINE_PREFIX,
    inline_code,
    install_commands,
    package_path,
    virtual_path,
)
from kitsunox.lang.javascript import language_for
from kitsunox.util.binary import binary_format, looks_binary
from kitsunox.util.formats import walk

# The relative specifiers a file loads: (path, content, grammar) -> specifiers (Stage 3 gives
# its cached `FileCapabilities.local_loads`).
Loads = Callable[[str, bytes, str], Sequence[str]]

MAX_CODE_FILES: Final = 300  # files run as code under another name, per version
NOT_CODE: Final = frozenset({"json", "node", "wasm"})  # Node's own loaders (case-sensitive)
_DECLARATIONS: Final = (".d.ts", ".d.cts", ".d.mts")
_NODE: Final = frozenset({"node", "node.exe", "nodejs"})
# `node` as npm names it to a script (`$npm_node_execpath`), and the common variable for it.
_NODE_VARIABLES: Final = frozenset(
    {
        *("$npm_node_execpath", "${npm_node_execpath}", "%npm_node_execpath%"),
        *("$NODE", "${NODE}", "%NODE%"),
    }
)
_RUNS_VALUE: Final = frozenset({"-r", "--require", "--import", "--loader", "--experimental-loader"})
# Options whose value is not a file to run (`-e`'s code is read as inline code). Another long
# option followed by a bare word that names no package file takes it as its value
# (`_BARE_VALUE`).
_OTHER_VALUE: Final = frozenset(
    {
        *("-e", "--eval", "-p", "--print", "--input-type", "-C", "--conditions", "--title"),
        *("--env-file", "--env-file-if-exists", "--watch-path", "--test-reporter"),
        *("--disable-warning", "--redirect-warnings", "--diagnostic-dir", "--report-dir"),
        *("--report-directory", "--report-filename", "--report-signal", "--icu-data-dir"),
        *("--openssl-config", "--tls-keylog", "--tls-cipher-list", "--unhandled-rejections"),
        *("--heapsnapshot-signal", "--secure-heap", "--secure-heap-min", "--dns-result-order"),
        *("--experimental-default-type", "--localstorage-file", "--test-name-pattern"),
        *("--test-skip-pattern", "--test-concurrency", "--test-shard", "--inspect-port"),
        *("--stack-size", "--max-old-space-size", "--max-semi-space-size", "--watch-kill-signal"),
    }
)
_BARE_VALUE: Final = re.compile(r"[A-Za-z0-9_:+-]+")  # no `.`, `/` or `\\`: not a path
_REDIRECTS: Final = frozenset({">", ">>", ">&", "&>", "<&", "<>", ">|", "<<", "<<<"})
_LIST_OPERATORS: Final = frozenset({"&&", "||", ";", "&", ";;", ";&", "(", ")"})
_OPERATORS: Final = re.compile(r"(&&|\|\||\|&|[;&|()<>])")
_SHELLS: Final = frozenset({"sh", "bash", "dash", "zsh", "ash", "ksh"})
_SHELL_COMMAND: Final = re.compile(r"-[a-z]*c")  # `-c`, `-lc`, `-ec`: the command follows
_CAT: Final = frozenset({"cat", "type"})
_STDIN: Final = frozenset({"<"})
_NO_SCRIPT: Final = frozenset({"-", "--"})  # the script from standard input; end of options
MAX_SHELL_DEPTH: Final = 4  # `sh -c` strings read inside one another
_NODE_SHEBANG: Final = re.compile(rb"\A#![^\n]*\bnode(?:js)?\b")
_ASSIGNMENT: Final = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*=")


def code_files(files: Mapping[str, bytes], loads: Loads) -> dict[str, str]:
    """The files of `files` without a JavaScript or TypeScript name that run as code, each with
    its grammar (path order of discovery: hook-run files, entries, then loads breadth first)."""
    found: dict[str, str] = {}
    queue: list[tuple[str, bytes, str]] = []

    def add(path: str) -> None:
        if path in found or len(found) >= MAX_CODE_FILES or not _runs_as_code(path, files):
            return
        found[path] = "typescript" if path.lower().endswith(_DECLARATIONS) else "javascript"
        queue.append((path, files[path], found[path]))

    commands = sorted(install_commands(files).items())
    for _, command in commands:
        for path in node_run_files(command, files):
            add(path)
    for command in gyp_commands(files):
        for path in node_run_files(command, files):
            add(path)
    for specifier in entry_specifiers(files, root=True):
        if not specifier.startswith("/") and "?" not in specifier:
            add(posixpath.normpath(specifier))
    queue.extend((p, files[p], lang) for p in sorted(files) if (lang := language_for(p)))
    for hook, command in commands:
        if inline := inline_code(command):
            queue.append((f"{INLINE_PREFIX}{hook}.js", "\n".join(inline).encode(), "javascript"))
    if inline := [text for command in gyp_commands(files) for text in inline_code(command)]:
        queue.append((GYP_INLINE, "\n".join(inline).encode(), "javascript"))
    position = 0
    while position < len(queue) and len(found) < MAX_CODE_FILES:
        path, content, language = queue[position]
        position += 1
        directory = "" if virtual_path(path) else posixpath.dirname(path)
        for specifier in loads(path, content, language):
            # A bundler's query (`./x.css?raw`) names no file of that name and is not followed;
            # Node's CommonJS loads a file whose name has a `?` or `#` (`./p#1`) as it is.
            target = posixpath.normpath(posixpath.join(directory, specifier))
            if target != ".." and not target.startswith(("../", "/")):
                add(target)
    return found


def _runs_as_code(path: str, files: Mapping[str, bytes]) -> bool:
    """Whether the package file `path`, once loaded or run, is parsed by Node as JavaScript
    and isn't already read as code by its name. Not: a name Node's own loaders read as data or
    native code (`NOT_CODE`, matched case-sensitively as Node does: `x.JSON` runs as
    JavaScript), and content that starts with a binary format's magic number
    (`util.binary.binary_format`). Content that only looks binary (under 70% printable in its
    first 8 KB) is code all the same unless its format's structure walks (`_binary_data`; fix
    loop F7, review of #6, R6-2): a block comment of control bytes before a payload is legal
    JavaScript, and `looks_binary` dropped the file from every rule at once."""
    content = files.get(path)
    if content is None or language_for(path) is not None:
        return False
    name = posixpath.basename(path)
    suffix = name.rsplit(".", 1)[-1] if "." in name.lstrip(".") else ""
    return suffix not in NOT_CODE and not _binary_data(content)


def _binary_data(content: bytes) -> bool:
    """Bytes Node can't parse as JavaScript: a binary format's magic number that can't begin
    text (`util.binary.binary_format`), or a format whose magic could (`wOF2`, `RIFF`, `GIF8`)
    whose structure walks to an end (`util.formats.walk`). A text-like magic number with no
    such structure behind it is an identifier, and what follows may be code."""
    if binary_format(content) is not None:
        return True
    walked = walk(content) if looks_binary(content) else None
    return walked is not None and walked.end is not None


def _words(segment: str) -> list[str]:
    """A command line's words, quotes removed; a backslash is a Windows separator, not an
    escape (`node .\\setup.foo`). Unbalanced quotes: split on whitespace."""
    lexer = shlex.shlex(segment, posix=True)
    lexer.whitespace_split = True
    lexer.escape = ""
    try:
        return list(lexer)
    except ValueError:
        return segment.split()


def _commands(line: str) -> list[list[list[str]]]:
    """One command line as its lists of pipelines: each pipeline its commands, each command
    its words (quotes removed; `<`, `>` and their kin as words of their own). Unbalanced
    quotes: the line split on whitespace and the operators."""
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.escape = ""
    try:
        tokens = list(lexer)
    except ValueError:
        tokens = [t for t in _OPERATORS.split(line) if t and not t.isspace()]
        tokens = [w for t in tokens for w in ([t] if _OPERATORS.fullmatch(t) else t.split())]
    out: list[list[list[str]]] = [[[]]]
    for token in tokens:
        if token in _LIST_OPERATORS:
            out.append([[]])
        elif token in ("|", "|&"):
            out[-1].append([])
        else:
            out[-1][-1].append(token)
    return out


def node_run_files(command: str, files: Mapping[str, bytes], depth: int = 0) -> tuple[str, ...]:
    """Package files one command line runs as JavaScript: the script `node` is given and the
    files it preloads (`-r`, `--require`, `--import`, `--loader`), and a file that is the
    command itself (after `VAR=value` assignments) whose first line is a `node` shebang.

    Fix loop F7 (review of #6, R6-17): also the file `node` reads from its standard input
    (`node < x`, `cat x | node`), a script after an option that takes a value
    (`--disable-warning DEP0040 x`), `node` named by npm's variable (`"$npm_node_execpath" x`,
    `$NODE`), and the command a shell is given (`sh -c 'node x'`, at most `MAX_SHELL_DEPTH`
    shells deep)."""
    found: list[str] = []
    for line in command.split("\n"):
        for pipeline in _commands(line):
            before: list[str] = []
            for words in pipeline:
                found.extend(_run_by(words, before, files, depth))
                before = words
    return tuple(dict.fromkeys(p for p in found if p in files))


def _is_node(word: str) -> bool:
    return posixpath.basename(word.replace("\\", "/")) in _NODE or word in _NODE_VARIABLES


def _run_by(
    words: list[str], before: list[str], files: Mapping[str, bytes], depth: int
) -> list[str]:
    """The files one command (`words`) runs as JavaScript; `before`: the command that pipes
    into it (empty when none does)."""
    while words and _ASSIGNMENT.match(words[0]):
        words = words[1:]
    found: list[str] = []
    if words and _NODE_SHEBANG.match(files.get(package_path(words[0]), b"")):
        found.append(package_path(words[0]))
    if words and posixpath.basename(words[0]) in _SHELLS and depth < MAX_SHELL_DEPTH:
        for at, word in enumerate(words[1:-1], start=1):
            if _SHELL_COMMAND.fullmatch(word):
                found.extend(node_run_files(words[at + 1], files, depth + 1))
                break
    node = next((i for i, word in enumerate(words) if _is_node(word)), None)
    if node is None:
        return found
    rest = words[node + 1 :]
    script = None
    at = 0
    while at < len(rest):
        token = rest[at]
        at += 1
        if token in _RUNS_VALUE:
            if at < len(rest):
                found.append(package_path(rest[at]))
            at += 1
        elif token in _OTHER_VALUE:
            if token in ("-e", "--eval", "-p", "--print"):
                return found  # inline code; what follows are its arguments
            at += 1
        elif token in _STDIN:
            if at < len(rest) and script is None:
                script = package_path(rest[at])
            at += 1
        elif token in _REDIRECTS:
            at += 1  # the redirect's target
        elif token in _NO_SCRIPT:
            continue  # the script from standard input; the end of node's options
        elif token.startswith("-"):
            name, equals, value = token.partition("=")
            if name in _RUNS_VALUE and value:
                found.append(package_path(value))
            elif (
                not equals
                and name.startswith("--")
                and at < len(rest)
                and not rest[at].startswith("-")
                and _BARE_VALUE.fullmatch(rest[at])
                and package_path(rest[at]) not in files
            ):
                at += 1  # an option's value (`--disable-warning DEP0040`), not a script
        elif script is None:
            script = package_path(token)
            break  # the script; what follows are its arguments
    if script is not None:
        found.append(script)
    elif before and posixpath.basename(before[0]) in _CAT:
        # `cat x | node`: node runs what it reads from the pipe
        found.extend(package_path(w) for w in before[1:] if not w.startswith("-"))
    return found
