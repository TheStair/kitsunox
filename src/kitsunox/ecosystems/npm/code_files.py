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

Not code: JSON (`.json` is parsed as data), native addons (`.node`), WebAssembly (`.wasm`),
binary content (`util.binary.looks_binary`), and a specifier with a query (`./x.css?raw` is a
bundler's raw import; Node's CommonJS would look for a file of that name). Type declarations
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
from kitsunox.util.binary import extension, looks_binary

# The relative specifiers a file loads: (path, content, grammar) -> specifiers (Stage 3 gives
# its cached `FileCapabilities.local_loads`).
Loads = Callable[[str, bytes, str], Sequence[str]]

MAX_CODE_FILES: Final = 300  # files run as code under another name, per version
NOT_CODE: Final = frozenset({"json", "node", "wasm"})  # Node's own loaders for these
_DECLARATIONS: Final = (".d.ts", ".d.cts", ".d.mts")
_SEGMENTS: Final = re.compile(r"&&|\|\||[;&|\n]")
_NODE: Final = frozenset({"node", "node.exe", "nodejs"})
_RUNS_VALUE: Final = frozenset({"-r", "--require", "--import", "--loader", "--experimental-loader"})
# Options whose value is not a file to run (`-e`'s code is read as inline code).
_OTHER_VALUE: Final = frozenset(
    {
        *("-e", "--eval", "-p", "--print", "--input-type", "-C", "--conditions", "--title"),
        *("--env-file", "--env-file-if-exists", "--watch-path", "--test-reporter"),
    }
)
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
            if "?" in specifier or "#" in specifier:
                continue  # a bundler's query (`?raw`, `?url`): not the file run as code
            target = posixpath.normpath(posixpath.join(directory, specifier))
            if target != ".." and not target.startswith(("../", "/")):
                add(target)
    return found


def _runs_as_code(path: str, files: Mapping[str, bytes]) -> bool:
    """Whether the package file `path`, once loaded or run, is parsed by Node as JavaScript
    and isn't already read as code by its name."""
    content = files.get(path)
    if content is None or language_for(path) is not None:
        return False
    return extension(path) not in NOT_CODE and not looks_binary(content)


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


def node_run_files(command: str, files: Mapping[str, bytes]) -> tuple[str, ...]:
    """Package files one command line runs as JavaScript: the script `node` is given and the
    files it preloads (`-r`, `--require`, `--import`, `--loader`), and a file that is the
    command itself (after `VAR=value` assignments) whose first line is a `node` shebang."""
    found: list[str] = []
    for segment in _SEGMENTS.split(command):
        tokens = _words(segment)
        while tokens and _ASSIGNMENT.match(tokens[0]):
            tokens = tokens[1:]
        if tokens and _NODE_SHEBANG.match(files.get(package_path(tokens[0]), b"")):
            found.append(package_path(tokens[0]))
        node = next(
            (i for i, t in enumerate(tokens) if posixpath.basename(t.replace("\\", "/")) in _NODE),
            None,
        )
        if node is None:
            continue
        rest = iter(tokens[node + 1 :])
        for token in rest:
            if token in _RUNS_VALUE:
                found.append(package_path(next(rest, "")))
            elif token in _OTHER_VALUE:
                if token in ("-e", "--eval", "-p", "--print"):
                    break  # inline code; what follows are its arguments
                next(rest, None)
            elif token.startswith("-"):
                name, _, value = token.partition("=")
                if name in _RUNS_VALUE and value:
                    found.append(package_path(value))
            else:
                found.append(package_path(token))
                break  # the script; what follows are its arguments
    return tuple(dict.fromkeys(p for p in found if p in files))
