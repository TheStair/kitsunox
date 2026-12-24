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
   `execa`, `execaSync`, `execaCommand`, `execaCommandSync`) whose first argument runs a
   publish: a string literal holding the command (`PUBLISH_COMMAND`: `npm publish`, also
   `pnpm`, `bun` or `yarn`'s), or the program `npm` (or `pnpm`, `bun`, `yarn`) with
   `publish` as the first word of its argument array;
2. the same file writes `package.json`: a `writeFile*` / `writeJson*` / `outputFile*` /
   `outputJson*` call, and the string `package.json`;
3. it gives the package a new name (`X.name = <computed value>`, where `X` is the object it
   writes back with `JSON.stringify(X` or a `writeJson`-style call, and the value isn't one
   fixed string or built from `X.name` itself), or it assigns `.version` and also draws a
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
"""

from __future__ import annotations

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
# A runner call's opening, up to its first argument.
_RUNNER: Final = re.compile(
    r"(?<![\w$])(?:exec|execSync|execFile|execFileSync|spawn|spawnSync"
    r"|execa|execaSync|execaCommand|execaCommandSync)\s*\(\s*"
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
    """The first runner call in `text` whose first argument publishes (part 1), or None."""
    for runner in _RUNNER.finditer(text):
        at = runner.end()
        if _PROGRAM.match(text, at):
            return runner
        literal = _LITERAL.match(text, at)
        if literal is not None and PUBLISH_COMMAND.search(literal.group(2)):
            return runner
    return None


def _renamed(text: str) -> re.Match[str] | None:
    """The first assignment that gives a package a new name (part 3): `X.name = <value>` where
    `X` is what the file writes back (`JSON.stringify(X`, or `X` handed to a `writeJson`-style
    call), and the value is computed (not one fixed string) and isn't built from `X`'s own name
    (`pkg.name = "@owner/" + pkg.name`, a GitHub Packages scope). `this.name = "MyError"` in an
    error class and `fn.name = ...` are no such thing (review fix: they made an ordinary release
    script MEDIUM). What the file writes back is read once (`written_back`), not searched for
    again at each assignment (fix loop F2, R8-8)."""
    written: frozenset[str] | None = None
    for found in _NAME_SET.finditer(text):
        target, value = found.group("target"), found.group("value")
        if target == "this" or _FIXED.fullmatch(value):
            continue
        own = re.escape(target)
        if re.search(rf"""(?<![\w$.]){own}(?:\.name\b|\[\s*["'`]name)""", value):
            continue
        written = written if written is not None else written_back(text)
        if target in written:
            return found
    return None


# What a file writes back as JSON: `JSON.stringify(X`, and `X` handed to a `writeJson`-style
# call (after its opening parenthesis, within `_WRITE_WINDOW` characters and no `;`).
_STRINGIFY: Final = re.compile(r"JSON\.stringify\s*\(\s*")
_WRITE_JSON: Final = re.compile(r"(?:write|output)J(?:son|SON)(?:Sync)?\s*\(")
_WRITE_WINDOW: Final = 200
_TARGET: Final = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*")
_WORD: Final = re.compile(r"\w")
_NOT_MEMBER: Final = re.compile(r"\b(?!\s*\.)")
_SPACE: Final = re.compile(r"\s*")
_ARGUMENT_END: Final = re.compile(r"\s*[,)]")


def written_back(text: str) -> frozenset[str]:
    """Every `X` (a name or a dotted path, as `_NAME_SET` reads a target) for which the file
    has `JSON.stringify(X` not followed by a member (`X\\b(?!\\s*\\.)`), or a `writeJson`/
    `outputJson`-style call whose arguments hold `, X)` or `(X,`-like (`[,(]\\s*X\\s*[,)]`)
    within `_WRITE_WINDOW` characters: the set one search per target found, read in one pass
    over the text."""
    out: set[str] = set()
    for call in _STRINGIFY.finditer(text):
        chain = _TARGET.match(text, call.end())
        if chain is None:
            continue
        start, path = call.end(), chain.group(0)
        # A target ends where `\b` holds and no `.` follows: the whole path (when no member
        # follows it), or inside one of its words where a `$` meets a word character.
        for end in range(1, len(path)):
            if (
                path[end - 1] != "."
                and path[end] != "."
                and bool(_WORD.match(path, end - 1)) != bool(_WORD.match(path, end))
            ):
                out.add(path[:end])
        if _NOT_MEMBER.match(text, start + len(path)):
            out.add(path)
    for call in _WRITE_JSON.finditer(text):
        for at in range(call.end(), min(call.end() + _WRITE_WINDOW + 1, len(text))):
            if text[at] == ";":
                break
            if text[at] not in ",(":
                continue
            first = _SPACE.match(text, at + 1)
            begin = first.end() if first is not None else at + 1
            chain = _TARGET.match(text, begin)
            if chain is not None and _ARGUMENT_END.match(text, chain.end()):
                out.add(chain.group(0))
    return frozenset(out)


class SelfPublish:
    """A file that runs `npm publish`, writes `package.json`, and sets the package's name, or
    its version from a random value in a timer or loop (module docstring). MEDIUM 3, at most
    one finding per file, at the publish call; JavaScript and TypeScript files only
    (`EXTENSIONS`, applied by Stage 2's path step)."""

    id: ClassVar[str] = "static.self-publish"
    # v2 (step 4 review fixes): the name must be the written package's and computed (`_renamed`):
    # any `.name =` counted, so an error class's `this.name = "ReleaseError"` in a release
    # script that publishes the version it is given was MEDIUM.
    version: ClassVar[int] = 2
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
                    "republishes the package it sits in under a new name or version: "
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
