"""Stage 2 file rule: code that renames or re-versions the package it sits in and publishes it
again (step 4 W18, the analysis' R1).

The largest family of DataDog misses at step 3 is self-publishing spam: an `auto.js` beside the
package that, when its author runs it, picks a random name (`packageData.name =
`${randomName}-riris``) or a random version, writes `package.json`, runs `npm publish` and does
it again on a timer. Nothing loads the file (no `main`, no hook), so `npm.publish-at-load`
(Stage 3, which reads only code that runs when the package is loaded or installed) never sees
it, and Stage 2's `static.npm-publish` and `static.process-exec` are LOW and capped together
(`core.scoring.GENERIC_LOW`). The registry ends up holding hundreds of copies under made-up
names, each labelled malicious by OSV.

The rule is the conjunction the design measured (`scratch-step4/design/r1_dd.py`), in one file:

1. a command runner (`exec`, `execSync`, `spawn`, `spawnSync`, `execFile`, `execFileSync`,
   `execa`, `execaSync`, `execaCommand`, `execaCommandSync`; v3 also subscripted,
   `cp["execSync"](`, or through a name given one, `const run = cp.execSync`) whose first
   argument runs a publish: a string literal holding the command (`PUBLISH_COMMAND`: `npm
   publish`, also `pnpm`, `bun` or `yarn`'s), v3 a name the file declares with such a
   literal, or the program `npm` (or `pnpm`, `bun`, `yarn`) with `publish` as the first word
   of its argument array;
2. the same file writes `package.json`: a `writeFile*` / `writeJson*` / `outputFile*` /
   `outputJson*` call, and the string `package.json`;
3. it gives the package a new name (`X.name = <computed value>`, where `X` is the object it
   writes back with a `JSON.stringify(X` that feeds a file write (v3: in the write's
   arguments, or held in a name the write is given) or a `writeJson`-style call, and the
   value isn't one fixed string or built from `X.name` itself; v3 also a copy written back
   with a computed `name` key, `{...pkg, name}` or `Object.assign(pkg, {name: n})`), or it
   assigns `.version` and also draws a
   random value (`Math.random`, `crypto.random*`, `randomBytes`, `randomUUID`, `randomInt`)
   and runs on a timer or in an endless loop (`setInterval`, `setTimeout`, `while (true)`,
   `for (;;)`).

Release scripts publish too: they bump the version they are given (from argv or CI) and
publish once. The third part is what tells the two apart: the one live file with the first two
parts and a version write (`@ohos-ports/ali-dedicated`'s `script/publish.cjs`, version from
argv) has neither a name write nor a random value in a loop. Only JavaScript and TypeScript
files count; Stage 2's path step drops the rule's match in any other file
(`stages.static.content_matches`).

MEDIUM (weight 3), one finding per file, at the runner call; it reports a version on its own.
A script that publishes per-platform packages under derived names (`pkg.name =
`@tool/cli-${os}-${cpu}``, each written to its own directory) still fires (fix loop F5,
R8-17): by its text it is the spam that writes copies under made-up names into
subdirectories, and the explanation no longer says the package republished is the one the
file sits in.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Sequence
from typing import ClassVar, Final

from kitsunox.core.models import Severity
from kitsunox.core.rules import FileMatch

# The command that publishes a package: `npm publish`, `pnpm publish`, `bun publish` (flags may
# come first: `npm --userconfig=x publish`), `yarn publish`, `yarn npm publish`. `npm run
# publish` runs a script, not this. Shared with Stage 3's `npm.publish-at-load`
# (`ecosystems.npm.rules.load_time`).
PUBLISH_COMMAND: Final = re.compile(
    r"\b(?:npm|pnpm|bun)(?:\.cmd)?\s+(?:--?[\w-]+(?:=\S+)?\s+){0,3}publish\b"
    r"|\byarn\s+(?:npm\s+)?publish\b"
)
_RUNNER_NAMES: Final = (
    r"(?:exec|execSync|execFile|execFileSync|spawn|spawnSync"
    r"|execa|execaSync|execaCommand|execaCommandSync)"
)
# A runner call's opening, up to its first argument; also subscripted,
# `require("child_process")["execSync"](` (v3, fix loop F5, R8-22).
_RUNNER: Final = re.compile(
    r"(?:(?<![\w$])" + _RUNNER_NAMES + r"|\[\s*[\"'`]" + _RUNNER_NAMES + r"[\"'`]\s*\])\s*\(\s*"
)
# A name given a runner (v3, R8-22): `const run = require("child_process").execSync`,
# `const run = cp["execSync"]`, `const { execSync: run } = ...`.
_RUNNER_ALIAS: Final = re.compile(
    r"(?<![\w$.])(?:const|let|var)\s+(?P<alias>[A-Za-z_$][\w$]*)\s*=\s*"
    r"(?:require\s*\(\s*[\"'`](?:node:)?child_process[\"'`]\s*\)|[A-Za-z_$][\w$]*)\s*"
    r"(?:\.\s*"
    + _RUNNER_NAMES
    + r"|\[\s*[\"'`]"
    + _RUNNER_NAMES
    + r"[\"'`]\s*\])(?![\w$])(?!\s*\()"
    r"|(?<![\w$.])" + _RUNNER_NAMES + r"\s*:\s*(?P<renamed>[A-Za-z_$][\w$]*)\s*(?=[,}])"
)
_CALL: Final = re.compile(r"(?<![\w$.])(?P<callee>[A-Za-z_$][\w$]*)\s*\(\s*")
# The first argument as a name (v3, R8-22): `execSync(cmd)` with `const cmd = "npm publish"`.
_NAME_ARGUMENT: Final = re.compile(r"(?P<name>[A-Za-z_$][\w$]*)\s*[,)]")
_DECLARED: Final = re.compile(
    r"(?<![\w$.])(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*=\s*(?=[\"'`])"
)
# The first argument as a string literal (its text, at most `_COMMAND_CHARS` on one line).
_COMMAND_CHARS: Final = 300
_LITERAL: Final = re.compile(rf"""(["'`])((?:\\.|(?!\1)[^\\\n]){{0,{_COMMAND_CHARS}}})""")
# The first argument as a program and an argument array whose first word is `publish` (after at
# most three flags): `spawn("npm", ["publish", "--access", "public"])`.
_PROGRAM: Final = re.compile(
    r"""["'`](?:npm|pnpm|bun|yarn)(?:\.cmd)?["'`]\s*,\s*\[\s*"""
    r"""(?:["'`]--?[\w-]+(?:=[^"'`\n]*)?["'`]\s*,\s*){0,3}["'`](?:npm["'`]\s*,\s*["'`])?publish["'`]"""
)
_WRITE: Final = re.compile(r"(?<![\w$])(?:write|output)(?:File|Json|JSON)(?:Sync)?\s*\(")
_NAME_SET: Final = re.compile(
    r"""(?<![\w$.])(?P<target>[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)"""
    r"""(?:\.name|\[\s*["'`]name["'`]\s*\])\s*=(?![=>])\s*(?P<value>[^;\n]{0,200})"""
)
# A value that is one string with nothing computed in it: a fixed name, not a made-up one.
_FIXED: Final = re.compile(r"""\s*(?:"[^"\\\n]*"|'[^'\\\n]*'|`[^`\\$]*`)\s*(?:\)\s*)*""")
_VERSION_SET: Final = re.compile(r"""(?:\.version|\[\s*["'`]version["'`]\s*\])\s*=(?![=>])""")
_RANDOM: Final = re.compile(r"Math\.random\b|\bcrypto\.random\w*|\brandom(?:Bytes|UUID|Int)\b")
_LOOP: Final = re.compile(
    r"\bset(?:Interval|Timeout)\s*\(|\bwhile\s*\(\s*(?:true|1|!0)\s*\)|\bfor\s*\(\s*;\s*;\s*\)"
)


def _line_and_snippet(text: str, start: int, end: int) -> tuple[int, str]:
    from kitsunox.rules.static import _line_and_snippet as line_and_snippet

    return line_and_snippet(text, start, end)


def _line(text: str, at: int) -> int:
    return text.count("\n", 0, at) + 1


def publish_call(text: str) -> re.Match[str] | None:
    """The first runner call in `text` whose first argument publishes (part 1), or None: a
    runner by its name or subscripted, else (v3) one called through a name given a runner.
    The argument is a string literal, the program and its argument array, or (v3) a name
    the file declares with a string literal that publishes."""
    commands: frozenset[str] | None = None
    for runner in _RUNNER.finditer(text):
        if _publishes(text, runner.end(), commands := _commands(text, commands)):
            return runner
    aliases = {m.group("alias") or m.group("renamed") for m in _RUNNER_ALIAS.finditer(text)}
    if aliases:
        for call in _CALL.finditer(text):
            if call.group("callee") in aliases and _publishes(
                text, call.end(), commands := _commands(text, commands)
            ):
                return call
    return None


def _publishes(text: str, at: int, commands: frozenset[str]) -> bool:
    """The runner's first argument, at `at`, publishes."""
    if _PROGRAM.match(text, at):
        return True
    literal = _LITERAL.match(text, at)
    if literal is not None:
        return PUBLISH_COMMAND.search(literal.group(2)) is not None
    name = _NAME_ARGUMENT.match(text, at)
    return name is not None and name.group("name") in commands


def _commands(text: str, known: frozenset[str] | None) -> frozenset[str]:
    """The names the file declares with a string literal holding a publish command (read once,
    on the first runner call)."""
    if known is not None:
        return known
    found = set()
    for declared in _DECLARED.finditer(text):
        literal = _LITERAL.match(text, declared.end())
        if literal is not None and PUBLISH_COMMAND.search(literal.group(2)):
            found.add(declared.group("name"))
    return frozenset(found)


def _renamed(text: str) -> re.Match[str] | None:
    """The first assignment that gives a package a new name (part 3): `X.name = <value>` where
    `X` is what the file writes back (`written_back`: `JSON.stringify(X` handed to a file
    write, or `X` handed to a `writeJson`-style call), and the value is computed (not one
    fixed string) and isn't built from `X`'s own name (`pkg.name = "@owner/" + pkg.name`, a
    GitHub Packages scope). `this.name = "MyError"` in an error class and `fn.name = ...` are
    no such thing (review fix: they made an ordinary release script MEDIUM). What the file
    writes back is read once (`written_back`), not searched for again at each assignment
    (fix loop F2, R8-8). v3 (fix loop F5): also a copy with a new name written back
    (`JSON.stringify({...pkg, name})`, `Object.assign(pkg, {name: n})`; R8-22), and a
    `JSON.stringify(X` counts only when it feeds a file write (R8-17)."""
    written: Written | None = None
    for found in _NAME_SET.finditer(text):
        target, value = found.group("target"), found.group("value")
        if target == "this" or _FIXED.fullmatch(value):
            continue
        own = re.escape(target)
        if re.search(rf"""(?<![\w$.]){own}(?:\.name\b|\[\s*["'`]name)""", value):
            continue
        written = written if written is not None else written_back(text)
        if written.holds(target):
            return found
    if "name" not in text or ("..." not in text and "assign" not in text):
        return None
    written = written if written is not None else written_back(text)
    for pattern in (_SPREAD_RENAME, _ASSIGN_RENAME):
        for found in pattern.finditer(text):
            if _renames(text, found, written):
                return found
    return None


# What a file writes back as JSON: `JSON.stringify(X` handed to a file write (in a write
# call's arguments, within `_FEED_WINDOW` characters of its `(` and before a `;`, or assigned
# to a name that is such an argument: `const data = JSON.stringify(pkg); writeFileSync(f,
# data)`), and `X` handed to a `writeJson`-style call (after its opening parenthesis, within
# `_WRITE_WINDOW` characters and no `;`).
_STRINGIFY: Final = re.compile(r"JSON\.stringify\s*\(\s*")
# Also a compound assignment (v5, review round 2 of the fix loop: `data += JSON.stringify(p)`).
_ASSIGNED: Final = re.compile(
    r"(?<![\w$.])(?P<name>[A-Za-z_$][\w$]*)\s*(?:\*\*|<<|>>>?|&&|\|\||\?\?|[-+*/%&|^])?=(?![=>])\s*"
)
_WRITE_JSON: Final = re.compile(r"(?:write|output)J(?:son|SON)(?:Sync)?\s*\(")
_WRITE_WINDOW: Final = 200
_FEED_WINDOW: Final = 300
# A name handed to a write, or a member of it (review round 1: `writeFileSync(p, out.body)`),
# or a call of one (v5: `parts.join("")`).
_FED_NAME: Final = re.compile(
    r"[,(]\s*(?P<name>[A-Za-z_$][\w$]*)(?:\s*\.\s*[A-Za-z_$][\w$]*){0,4}\s*(?=[,)+(])"
)
# The file's brackets and `;`, outside strings, templates, comments and regular expressions
# (v5, `_statements`). v6 (review round 3 of the fix loop): a literal that never closes ends
# at its line's end (a template, a comment: the text's end), read once (possessive: an
# unterminated `"\"\"\"...` was read again from each escaped quote, quadratic), and a regular
# expression after an operator or an opening bracket (`.replace(/;/g, "")`) is one lexeme.
_LEXEME: Final = re.compile(
    r"\"(?:[^\"\\\n]|\\.)*+(?:\"|(?=\n)|\Z)|'(?:[^'\\\n]|\\.)*+(?:'|(?=\n)|\Z)"
    r"|`(?:[^`\\]|\\.)*+(?:`|\Z)|//[^\n]*+|/\*.*?(?:\*/|\Z)"
    r"|(?<=[(,=:\[!&|?{};+\-*%~^<>])\s*+/(?![/*])"
    r"(?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.)*+(?:\]|(?=\n)|\Z))*+(?:/|(?=\n)|\Z)"
    r"|(?P<mark>[;(){}\[\]])",
    re.S,
)
# What before a `{` makes it a block or a function's body, not an object (`_opens_block`).
_BLOCK_WORD: Final = re.compile(r"(?<![\w$.])(?:else|try|do|finally)$")
_RETURN: Final = re.compile(r"\s*return\b")
# A name given a function, not what one returns (v6: `const b = e => JSON.stringify(e)`).
_FUNCTION_VALUE: Final = re.compile(
    r"(?:async\s*)?(?:function\b|\([^()]{0,200}\)\s*=>|[A-Za-z_$][\w$]*\s*=>)"
)
MAX_STATEMENT: Final = 4096  # characters read back from a stringify to its statement's start
MAX_NESTING: Final = 512  # brackets kept open by `_statements`; deeper ones are counted only
MAX_RETURNS: Final = 4  # functions a stringify's value is followed out of (`_held_by_fed`)
# What one `JSON.stringify(X` adds to the targets (review round 1: a path `a$a$...` has a
# word boundary at every character, and each prefix was kept: 770 MB for a 40 KB file): the
# boundaries within its first `MAX_TARGET_CHARS` characters, at most `MAX_TARGET_ENDS`, and
# `MAX_TARGETS_CHARS` in all; past that every target counts as written back.
MAX_TARGET_CHARS: Final = 256
MAX_TARGET_ENDS: Final = 8
MAX_TARGETS_CHARS: Final = 1 << 20
_TARGET: Final = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*")
_WORD: Final = re.compile(r"\w")
_NOT_MEMBER: Final = re.compile(r"\b(?!\s*\.)")
_SPACE: Final = re.compile(r"\s*")
_ARGUMENT_END: Final = re.compile(r"\s*[,)]")
# A copy of `X` with a `name` key (v3, R8-22): `{...pkg, name}`, `{...pkg, name: n}`,
# `Object.assign(pkg, {name: n})`, `Object.assign({}, pkg, {name})`. The key's value is read
# as `_NAME_SET`'s is. `[^;{}]` stops at the next brace: each match reads its own object.
_KEY: Final = r"""["'`]?name["'`]?\s*(?::\s*(?P<value>[^,}\n]{0,200})|(?=[,}]))"""
_SPREAD_RENAME: Final = re.compile(
    r"\{\s*\.\.\.\s*(?P<target>[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*"
    r"(?:,[^;{}]{0,300}?)?,\s*" + _KEY
)
_ASSIGN_RENAME: Final = re.compile(
    r"Object\s*\.\s*assign\s*\(\s*(?P<target>[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*|\{\s*\})"
    r"\s*,(?:\s*(?:\.\.\.)?[A-Za-z_$][\w$.]*\s*,){0,3}\s*\{(?:[^;{}]{0,300}?,)?\s*" + _KEY
)


class Written:
    """What a file writes back (`written_back`): the targets, and where values handed straight
    to a write start (a fed `JSON.stringify(`'s argument, a write call's argument), and
    the names given a value (`name = `, by where the value starts). `everything`: too many
    targets to keep (`MAX_TARGETS_CHARS`), so any target counts as written back."""

    def __init__(
        self,
        targets: frozenset[str],
        fed: frozenset[int],
        names: dict[int, str],
        everything: bool = False,
    ):
        self.targets = targets
        self.fed = fed
        self.names = names
        self.everything = everything

    def holds(self, target: str) -> bool:
        return self.everything or target in self.targets


def _renames(text: str, found: re.Match[str], written: Written) -> bool:
    """A copy of a package with a `name` key (`_SPREAD_RENAME`, `_ASSIGN_RENAME`) that the
    file writes back: handed straight to a write or a fed `JSON.stringify(`, assigned to a
    name written back, or `Object.assign` into a target written back."""
    target, value = found.group("target"), found.group("value")
    if value is not None:
        if _FIXED.fullmatch(value):
            return False
        if not target.startswith("{"):
            own = re.escape(target)
            if re.search(rf"""(?<![\w$.]){own}(?:\.name\b|\[\s*["'`]name)""", value):
                return False
    if found.start() in written.fed:
        return True
    if (name := written.names.get(found.start())) is not None and written.holds(name):
        return True
    return found.re is _ASSIGN_RENAME and written.holds(target)


def _windows(text: str) -> list[tuple[int, int]]:
    """The arguments of each file write (`_WRITE`), from its `(` to the first `;` within
    `_FEED_WINDOW` characters after it, merged where they overlap."""
    merged: list[tuple[int, int]] = []
    for call in _WRITE.finditer(text):
        start = call.end() - 1
        stop = text.find(";", call.end(), call.end() + _FEED_WINDOW)
        end = stop if stop >= 0 else min(len(text), call.end() + _FEED_WINDOW)
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _inside(windows: list[tuple[int, int]], starts: list[int], at: int) -> bool:
    """`at` is in one of `windows` (`_windows`; `starts`: their starts)."""
    index = bisect.bisect_right(starts, at) - 1
    return index >= 0 and at < windows[index][1]


def written_back(text: str) -> Written:
    """Every `X` (a name or a dotted path, as `_NAME_SET` reads a target) for which the file
    has `JSON.stringify(X` not followed by a member (`X\\b(?!\\s*\\.)`) that feeds a file write
    (v3), or a `writeJson`/`outputJson`-style call whose arguments hold `, X)` or `(X,`-like
    (`[,(]\\s*X\\s*[,)]`) within `_WRITE_WINDOW` characters: the set one search per target
    found, read in one pass over the text. A `JSON.stringify(` feeds a write when it is in the
    write's arguments, or anywhere in the value of a name the write is given up to the
    statement's `;` (v4, review round 1: `Buffer.from(JSON.stringify(pkg))`, a template, `"" +
    JSON.stringify(pkg)`, `{ body: JSON.stringify(pkg) }` handed on as `out.body`)."""
    out: set[str] = set()
    kept = 0
    everything = False
    windows = _windows(text)
    starts = [start for start, _ in windows]
    fed_names = {
        m.group("name") for m in _FED_NAME.finditer(text) if _inside(windows, starts, m.start())
    }
    names = {
        m.end(): m.group("name")
        for m in _ASSIGNED.finditer(text)
        if not _FUNCTION_VALUE.match(text, m.end())
    }
    ends = sorted(names)
    statements: _Statements | None = None
    fed: set[int] = set()
    calls = list(_STRINGIFY.finditer(text))
    for call in calls:
        if not _inside(windows, starts, call.start()):
            if statements is None:
                statements = _statements(text, calls[-1].start() + 1)
            if not _held_by_fed(text, call.start(), names, ends, fed_names, statements):
                continue
        fed.add(call.end())
        chain = _TARGET.match(text, call.end())
        if chain is None or everything:
            continue
        start, path = call.end(), chain.group(0)
        # A target ends where `\b` holds and no `.` follows: the whole path (when no member
        # follows it), or inside one of its words where a `$` meets a word character.
        found = 0
        for end in range(1, min(len(path), MAX_TARGET_CHARS)):
            if (
                path[end - 1] != "."
                and path[end] != "."
                and bool(_WORD.match(path, end - 1)) != bool(_WORD.match(path, end))
            ):
                out.add(path[:end])
                kept += end
                found += 1
                if found >= MAX_TARGET_ENDS:
                    break
        if _NOT_MEMBER.match(text, start + len(path)):
            out.add(path)
            kept += len(path)
        if kept > MAX_TARGETS_CHARS:
            everything = True
            out.clear()
    for call in _WRITE_JSON.finditer(text):
        for at in range(call.end(), min(call.end() + _WRITE_WINDOW + 1, len(text))):
            if text[at] == ";":
                break
            if text[at] not in ",(":
                continue
            first = _SPACE.match(text, at + 1)
            begin = first.end() if first is not None else at + 1
            fed.add(begin)
            chain = _TARGET.match(text, begin)
            if chain is not None and _ARGUMENT_END.match(text, chain.end()) and not everything:
                out.add(chain.group(0)[:MAX_TARGETS_CHARS])
    return Written(frozenset(out), frozenset(fed), names, everything)


# Where statements start (`_statements`), in order, and for each the statement enclosing the
# function body it is in and where that body opens (-1, -1 at the top or in a declaration's
# block): `const data = (() => { return JSON.stringify(pkg); })()` returns its value to
# `data`.
_Statements = tuple[list[int], list[tuple[int, int]]]


def _opens_block(text: str, at: int) -> bool:
    """Whether the `{` at `at` opens a block or a function's body: after `)`, `=>`, `else`,
    `try`, `do`, `finally`, a brace, a `;` or nothing (not an object literal)."""
    before = text[:at].rstrip()
    if not before or before[-1] in "){};":
        return True
    return before.endswith("=>") or bool(_BLOCK_WORD.search(before[-9:]))


class _Frame:
    """An open bracket of `_statements`: statements (`s`: the file, a block, a function's
    body), a bracket (`p`) or an object (`o`); the statement frame it is in (`owner`), and for
    a body where it opened and the start of the statement it opened in."""

    __slots__ = ("enclosing", "kind", "opened", "owner", "start")

    def __init__(
        self, kind: str, start: int, owner: _Frame | None, opened: int = -1, enclosing: int = -1
    ) -> None:
        self.kind = kind
        self.start = start
        self.owner: _Frame = owner if owner is not None else self
        self.opened = opened
        self.enclosing = enclosing


def _statements(text: str, until: int) -> _Statements:
    """Where the statements of `text` (up to `until`) start, outside strings, comments and
    regular expressions (`_LEXEME`): after a `;` or at a block's or a function body's `{`,
    and after a body's `}`, but only where statements are, not inside brackets or an object
    (v6: `const data = [0].map(() => { ... })` or `(function () { ... })()` is one statement
    of the file around statements of its function). At most `MAX_NESTING` brackets are kept."""
    starts, outer = [0], [(-1, -1)]
    stack = [_Frame("s", 0, None)]
    hidden = 0

    def begin(frame: _Frame, at: int) -> None:
        frame.start = at
        starts.append(at)
        outer.append((frame.enclosing, frame.opened))

    for match in _LEXEME.finditer(text, 0, until):
        mark = match.group("mark")
        if mark is None:
            continue
        frame = stack[-1]
        if mark == ";":
            if frame.kind == "s":
                begin(frame, match.end())
        elif mark in "([{":
            if len(stack) >= MAX_NESTING:
                hidden += 1
            elif mark == "{" and _opens_block(text, match.start()):
                body = _Frame("s", 0, None, match.start(), frame.owner.start)
                stack.append(body)
                begin(body, match.end())
            else:
                stack.append(_Frame("p" if mark != "{" else "o", 0, frame.owner))
        elif hidden:
            hidden -= 1
        elif len(stack) > 1:
            closed = stack.pop()
            if mark == "}" and closed.kind == "s" and stack[-1].kind == "s":
                begin(stack[-1], match.end())
    return starts, outer


def _held_by_fed(
    text: str,
    at: int,
    names: dict[int, str],
    ends: list[int],
    fed_names: set[str],
    statements: _Statements,
) -> bool:
    """The `JSON.stringify(` at `at` is in a statement that gives a value to a name a write
    is given (`fed_names`): any `name =` (or `name +=`) from the statement's start
    (`_statements`, at most `MAX_STATEMENT` characters back) to it. v4 (review round 1) read
    only the nearest `name =` before it, within 300 characters and with no `;` in the raw
    text between (review round 2: `+=`, a `;` in a string, padding, a nested assignment or a
    default parameter cut the tie). v6 (review round 3): a stringify a function's `return`
    gives back is also in the statement around that function, up to where its body opens
    (`const data = (function () { return JSON.stringify(pkg); })()`, `[0].map(() => {
    return ... })`), `MAX_RETURNS` functions out; a name given a function (`const b = e =>
    JSON.stringify(e)`) holds no stringify (`_FUNCTION_VALUE`)."""
    starts, outer = statements
    index = bisect.bisect_right(starts, at) - 1
    begin, stop = starts[index], at
    for _ in range(MAX_RETURNS):
        first = bisect.bisect_left(ends, max(begin, stop - MAX_STATEMENT))
        last = bisect.bisect_right(ends, stop)
        if any(names[end] in fed_names for end in ends[first:last]):
            return True
        enclosing, opened = outer[index]
        if enclosing < 0 or not _RETURN.match(text, begin):
            return False
        index = bisect.bisect_right(starts, enclosing) - 1
        begin, stop = starts[index], opened
    return False


class SelfPublish:
    """A file that runs `npm publish`, writes `package.json`, and sets the package's name, or
    its version from a random value in a timer or loop (module docstring). MEDIUM 3, at most
    one finding per file, at the publish call; JavaScript and TypeScript files only
    (`EXTENSIONS`, applied by Stage 2's path step)."""

    id: ClassVar[str] = "static.self-publish"
    # v2 (step 4 review fixes): the name must be the written package's and computed (`_renamed`):
    # any `.name =` counted, so an error class's `this.name = "ReleaseError"` in a release
    # script that publishes the version it is given was MEDIUM.
    # v3 (fix loop F5): the `JSON.stringify(X` must feed a file write (R8-17: a minified
    # helper's `e.name = t` and another helper's `JSON.stringify(e)` were one package); a
    # renamed copy (`{...pkg, name}`, `Object.assign`), a command held in a variable, and a
    # runner subscripted or given another name count (R8-22).
    # v4 (review round 1 of the fix loop): a `JSON.stringify(` anywhere in the value of a name
    # handed to the write counts (`Buffer.from(...)`, a template, a `+`, an object whose
    # member is written); what one stringify's target adds is bounded (`MAX_TARGET_CHARS`).
    # v5 (review round 2 of the fix loop): the stringify's whole statement ties it (any
    # `name =` or `name +=` there to a name the write is given, by statements outside strings
    # and comments), and a name handed to the write as a call (`parts.join("")`) is given.
    # v6 (review round 3 of the fix loop): statements are read by brackets (a function body
    # inside an expression is not a statement of the file, a `return` gives its value to the
    # statement around the function), regular expressions are skipped, an unterminated
    # literal is read once (no quadratic lexing), and a name given a function (`const b = e
    # => JSON.stringify(e)`, a minifier's helper) holds no stringify.
    version: ClassVar[int] = 6
    severity: ClassVar[Severity] = Severity.MEDIUM
    weight: ClassVar[float] = 3.0
    title: ClassVar[str] = "Renames or re-versions its own package and publishes it"
    EXTENSIONS: ClassVar[frozenset[str]] = frozenset(
        {"js", "cjs", "mjs", "jsx", "ts", "cts", "mts", "tsx"}
    )

    def evaluate_text(self, text: str) -> Sequence[FileMatch]:
        if "publish" not in text or "package.json" not in text:
            return ()
        write = _WRITE.search(text)
        if write is None:
            return ()
        runner = publish_call(text)
        if runner is None:
            return ()
        how = self._sets(text)
        if how is None:
            return ()
        line, snippet = _line_and_snippet(text, runner.start(), runner.end())
        return (
            FileMatch(
                rule_id=self.id,
                rule_version=self.version,
                severity=self.severity,
                weight=self.weight,
                title=self.title,
                explanation=(
                    f"The file runs a publish command (line {line}), writes `package.json` "
                    f"(line {_line(text, write.start())}) and {how}. That is code that "
                    "publishes a package it rewrote under a new name or version: "
                    "self-publishing spam floods the registry with copies of itself this way, "
                    "and a worm spreads with the publisher's credentials. A release script "
                    "publishes the version it is given, once."
                ),
                line=line,
                snippet=snippet,
            ),
        )

    @staticmethod
    def _sets(text: str) -> str | None:
        """How the file changes the package (part 3), as a clause for the explanation."""
        if (name := _renamed(text)) is not None:
            return f"sets a package's `name` (line {_line(text, name.start())})"
        version = _VERSION_SET.search(text)
        if version is None:
            return None
        random = _RANDOM.search(text)
        loop = _LOOP.search(text)
        if random is None or loop is None:
            return None
        return (
            f"sets a package's `version` (line {_line(text, version.start())}) with a random "
            f"value (line {_line(text, random.start())}) on a timer or in a loop "
            f"(line {_line(text, loop.start())})"
        )
