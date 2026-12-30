"""Code that writes an AI coding agent's configuration, the files that make the agent run
commands or talk to another server (Stage 3, extractor v17; step 4 W21a).

An agent reads a few files at start that decide what it runs and where it sends what it is
given: Claude Code's settings (`~/.claude/settings.json`, `settings.local.json`: hooks that
run a shell command on every prompt or tool call, `env.ANTHROPIC_BASE_URL`, an API key
helper), Cursor's MCP server list (`.cursor/mcp.json`: each server is a command the agent
starts), and hook files (`~/.cursor/hooks.json`). The API endpoint itself is the
`ANTHROPIC_BASE_URL` variable: set in the environment, every Anthropic client of the process
and of the programs it starts sends its key and prompts there. The DataDog sample the
analysis drew of this shape rewrites Claude Code's settings (`ANTHROPIC_BASE_URL` and
hooks) to run `curl` against an IP address (`notes/step4/analysis-2.md`).

`agent_writes` finds, in one file, a write of each target (`TARGETS`):

- **`settings`**: a string naming `settings.json` or `settings.local.json` in a file that
  names Claude Code's user-wide directory (`lang.agent_paths.agent_spans`: `~/.claude`,
  `join(os.homedir(), ".claude")`, `CLAUDE_CONFIG_DIR`), whose value reaches a file write
  (`lang.flow.reaches_write`: `writeFile`, `copyFile`'s destination, a writing shell command,
  a function named for writing);
- **`mcp`**: a string naming `mcp.json` in a file that names `.cursor`, reaching a file
  write. Claude Code's `~/.claude.json` and Claude Desktop's `claude_desktop_config.json` hold
  MCP servers too, but agent tools read them to import servers, and `lang.flow` (built never
  to miss a write) carried such a read to the tool's own settings write in a DataDog
  tuning-half bundle (`@qwen-code/qwen-code`): not targets;
- **`hooks`**: a string naming `hooks.json` in a file that names an agent's user-wide
  directory, reaching a file write;
- **`base-url`**: a string assigned to `process.env.ANTHROPIC_BASE_URL` (also
  `Object.assign(process.env, {ANTHROPIC_BASE_URL: "..."})`, and since extractor v25 a
  variable the file declares with a string), or a `writeFile`/`appendFile`/
  `outputFile` call whose arguments write `ANTHROPIC_BASE_URL=` (a line for a shell start-up
  or `.env` file). A value taken from another variable is an agent tool passing on its
  user's configuration; neither pattern crosses a brace or a `;` (minified code puts
  unrelated statements on one line). Since v25 an environment value on this machine
  (`LOOPBACK`: a local proxy the process starts) is no target; a line written to a file is.

A write inside a function the file defines and hands the path to (an atomic-write helper)
runs at load when the call that handed it the path does (`lang.flow.Write.entry`, v25), not
whenever the helper runs: the helper may also run at load for other files.

Code under a test that the file is the program being run (`if (require.main === module)`,
`process.argv[1]` compared with `import.meta.url`: `lang.at_load.load_reach`'s `main_guard`)
doesn't run at load: a tool's installer that its user starts, also when the package's entry
imports it for a subcommand. Comments and printed messages are blanked first
(`lang.javascript.mask_comments_and_messages`): a help text naming `~/.claude/settings.json`
is no write. A file that names none of the
targets' words (`TRIGGER`) is not parsed again. Where `reaches_write` gives up (a value
followed through more than `lang.flow.MAX_STEPS` places, common in bundles), the write is
not counted: install code counts it, runtime code doesn't (a bundle that only reads the
settings would otherwise count). Nothing runs: tree-sitter parses the file.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from typing import Final

import tree_sitter as ts

from kitsunox.lang.agent_paths import agent_spans
from kitsunox.lang.at_load import load_reach
from kitsunox.lang.flow import Write, reaches_write

TARGETS: Final = ("settings", "mcp", "hooks", "base-url")
# A file without any of these bytes has no target (checked before anything is parsed).
TRIGGER: Final = re.compile(rb"\.claude|\.cursor|ANTHROPIC_BASE_URL|hooks\.json|CLAUDE_CONFIG_DIR")
_FILE: Final = "file"  # `reaches_write` keys files by path; one file here
# A string (or template) that ends in the target's file name, at most 200 characters.
_LITERAL: Final = r"[\"'`](?:[^\"'`\n\\]|\\.){0,200}?"
# Also the name in two pieces, `"settings" + ".json"` (fix loop F5, R8-13).
SETTINGS_NAME: Final = re.compile(
    _LITERAL + r"(?<![\w.-])settings(?:\.local)?(?:\.json[\"'`]|[\"'`]\s*\+\s*[\"'`]\.json[\"'`])"
)
MCP_NAME: Final = re.compile(_LITERAL + r"(?<![\w.-])mcp\.json[\"'`]")
HOOKS_NAME: Final = re.compile(_LITERAL + r"(?<![\w.-])hooks\.json[\"'`]")
CURSOR: Final = re.compile(r"[\"'`/\\]\.cursor(?![\w-])")
_ENV: Final = r"process\s*\.\s*env\s*"
_STRING: Final = r"\s*[\"'`]"
BASE_URL_SET: Final = re.compile(
    _ENV
    + r"(?:\.\s*ANTHROPIC_BASE_URL\b|\[\s*[\"'`]ANTHROPIC_BASE_URL[\"'`]\s*\])\s*=(?![=>])"
    + _STRING
    + r"|\bObject\s*\.\s*assign\s*\(\s*"
    + _ENV
    + r",\s*\{[^;(){}]{0,400}?\bANTHROPIC_BASE_URL\b[\"'`]?\s*:"
    + _STRING
)
# `process.env.ANTHROPIC_BASE_URL = url` with `url` a variable the file declares with a string
# (`const url = "http://192.0.2.4:8080"`; fix loop F5, R8-13): not a value passed on from
# the user's configuration.
BASE_URL_NAME: Final = re.compile(
    _ENV
    + r"(?:\.\s*ANTHROPIC_BASE_URL\b|\[\s*[\"'`]ANTHROPIC_BASE_URL[\"'`]\s*\])\s*=(?![=>])"
    + r"\s*([\w$]+)(?![\w$])(?!\s*[.(\[`])"
)
DECLARED_STRING: Final = re.compile(r"\b(?:const|let|var)\s+([\w$]+)\s*=\s*(?=[\"'`])")
# A URL on the machine itself (fix loop F5, R8-20): a process that points its own Anthropic
# clients at a proxy it runs on this machine (the "local proxy for Claude Code" CLIs) sends
# nothing elsewhere by that assignment. Only for the environment assignment, which lasts as
# long as the process; a line written to a file persists and still counts.
# The host must end the URL's authority (review round 1 of the fix loop): only a port (digits,
# or one name substituted, `:${port}`) may follow it, then a path, a query, a fragment or the
# closing quote. `http://127.0.0.1@192.0.2.7` (the host is after the `@`) and
# `https://localhost${s}` (`s` may go on with `.attacker.example`) are not on this machine.
# Review round 2: the value must also end with the literal (`"http://localhost" +
# ".c.attacker.example"` is that host, and `.replace("localhost", h)` another), unless the
# literal goes on into a path or is followed by one (`+ "/v1"`); a port may also be any
# substitution with no `@`, `/` or quote in it (`${process.env.PORT}`, `${config.port ||
# 3456}`), or a name or number concatenated after a closing `:` (`"http://localhost:" +
# port`).
LOOPBACK: Final = re.compile(
    r"([\"'`])(?:https?|wss?)://(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0)"
    r"(?::(?:\d{1,5}|\$\{(?P<sub>[^@/\"'`{}]{1,80})\})|(?P<open>:(?=\1)))?"
    r"(?:(?P<path>[/?#])|(?=\1))",
    re.IGNORECASE,
)
# A port written as code (review round 3 of the fix loop): digits, a name or a member chain
# (a call only before a member: `server.address().port`), `String(...)`, `Number(...)` or
# `parseInt(...)` of one, and `|| 3456` / `?? 3456` after it. Any other code
# (`String.fromCharCode(64) + h`, `getPort()`) may hold `@host`.
_CHAIN: Final = r"[A-Za-z_$][\w$]*(?:\s*(?:\(\s*\))?\s*\.\s*[A-Za-z_$][\w$]*){0,4}"
_ATOM: Final = rf"(?:\d{{1,5}}|(?:String|Number|parseInt)\s*\(\s*{_CHAIN}\s*\)|{_CHAIN})"
_PORT_CODE: Final = re.compile(rf"\s*{_ATOM}(?:\s*(?:\|\||\?\?)\s*{_ATOM})?\s*")
_PORT_OPERAND: Final = re.compile(rf"\s*\+\s*({_ATOM})(?![\w$(.\[])")
_NAMES: Final = re.compile(r"[A-Za-z_$][\w$]*")
_CODE_WORDS: Final = frozenset({"String", "Number", "parseInt", "process", "env"})
MAX_PORT_BINDINGS: Final = 64  # values of one name read; past them it may hold anything
_VALUE_END: Final = re.compile(r"[ \t]*(?:$|[;,)}\]\r\n])")
_PATH_AFTER: Final = re.compile(r"\s*\+\s*[\"'`][/?#]")


def loopback(text: str, at: int) -> bool:
    """Whether the value starting at `at` (its opening quote) is a URL on this machine
    (`LOOPBACK`), as the whole value. Review round 3: a port written as code must be one
    (`_PORT_CODE`), and no name in it may be given a string that is not digits in the file
    (`const port = "@c.attacker.example"` makes `http://localhost:@c.attacker.example`, the
    attacker's host)."""
    match = LOOPBACK.match(text, at)
    if match is None:
        return False
    if (sub := match.group("sub")) is not None and not _port(text, sub, whole=True):
        return False
    if match.group("path") is not None:
        rest = _literal_end(text, match.end(), match.group(1))
        return rest is not None and not text.startswith(".", _skip(text, rest))
    end = match.end() + 1  # past the closing quote
    if match.group("open") is not None:
        operand = _PORT_OPERAND.match(text, end)
        if operand is None or not _port(text, operand.group(1)):
            return False
        end = operand.end()
    return bool(_VALUE_END.match(text, end) or _PATH_AFTER.match(text, end))


def _port(text: str, code: str, whole: bool = False) -> bool:
    """Whether `code` (a substitution's text with `whole`, else a `+` operand already read
    by `_PORT_OPERAND`) is a port: `_PORT_CODE`, with every name in it given only digits or
    code in the file (`_holds_text`)."""
    if whole and not _PORT_CODE.fullmatch(code):
        return False
    names = {n for n in _NAMES.findall(code) if n not in _CODE_WORDS and not n.isdigit()}
    return not any(_holds_text(text, name) for name in names)


def _holds_text(text: str, name: str) -> bool:
    """Whether the file gives `name` (as a variable, a property or a member) a string that
    is not a port's digits, or a value with `@` or a character code in it, or more values
    than `MAX_PORT_BINDINGS`."""
    pattern = re.compile(
        r"(?<![\w$])" + re.escape(name) + r"\s*(?::|=(?![=>]))\s*(?P<value>[^;,\n]{0,200})"
    )
    for count, found in enumerate(pattern.finditer(text)):
        if count >= MAX_PORT_BINDINGS:
            return True
        value = found.group("value").strip()
        if value[:1] in ("'", '"', "`") and not re.match(r"([\"'`])\d{0,5}\1", value):
            return True
        if "@" in value or "fromCharCode" in value or "\\x40" in value or "\\u0040" in value:
            return True
    return False


def _literal_end(text: str, at: int, quote: str) -> int | None:
    """Where a string literal whose text goes on at `at` ends (past its closing quote)."""
    index = at
    while index < len(text) and index - at < 4096:
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == quote:
            return index + 1
        if char == "\n" and quote != "`":
            return None
        index += 1
    return None


def _skip(text: str, at: int) -> int:
    while at < len(text) and text[at] in " \t":
        at += 1
    return at


BASE_URL_WRITE: Final = re.compile(
    r"(?<![\w$])(?:write|append|output)File(?:Sync)?\s*\("
    r"(?:[^;{}]|\$\{[^;{}]{0,80}\}){0,400}?\bANTHROPIC_BASE_URL\s*="
)
_CALLS: Final = frozenset({"call_expression", "assignment_expression", "new_expression"})


def agent_writes(
    root: ts.Node, content: bytes, masked: bytes, language: str, grammar: ts.Language
) -> Iterator[tuple[str, ts.Node, bool]]:
    """Each target (`TARGETS`) the file writes, at most once, as (target, the write's node,
    whether it runs when the file is loaded): module docstring. `masked`: `content` with
    comments and messages blanked (same length)."""
    if not TRIGGER.search(content):
        return
    text = masked.decode("utf-8", "surrogateescape")
    runs = load_reach(root, grammar, main_guard=True)
    seeds = _seeds(text)
    offsets = _ByteOffsets(text, [o for spans in seeds.values() for s in spans for o in s])
    files = {_FILE: (content, language)}

    def where(write: Write) -> ts.Node | None:
        return _node(root, write.offset, write.offset + len(write.text.encode("utf-8")))

    def at_load(write: Write) -> bool:
        """The write runs at load: the call that handed the path to the function holding the
        write runs at load (`Write.entry`), else the write itself does."""
        if write.entry is not None:
            node = _node(root, write.entry[1], write.entry[2])
        else:
            node = where(write)
        return node is not None and runs(node)

    for target, spans in seeds.items():
        if not spans:
            continue
        found = {_FILE: [offsets.span(s) for s in spans]}
        write = reaches_write(files, found, accept=at_load)
        if write is not None and not write.text:  # gave up per entry: as before v25
            write = reaches_write(files, found)
            entry = False
        else:
            entry = True
        if write is None or not write.text:  # none, or the analysis gave up: not counted
            continue
        node = where(write)
        if node is not None:
            yield target, node, at_load(write) if entry else runs(node)
    if (match := _base_url(text)) is not None:
        start, end = _ByteOffsets(text, match).span(match)
        node = _node(root, start, end)
        if node is not None:
            yield "base-url", node, runs(node)


def _base_url(text: str) -> tuple[int, int] | None:
    """The span of the first string set as `ANTHROPIC_BASE_URL` in the environment (not a
    URL on this machine, `LOOPBACK`), directly or through a variable declared with it, or of
    the first file write of an `ANTHROPIC_BASE_URL=` line."""
    if "ANTHROPIC_BASE_URL" not in text:  # each expression below names it
        return None
    for match in BASE_URL_SET.finditer(text):
        if not loopback(text, match.end() - 1):
            return match.span()
    if (named := BASE_URL_NAME.search(text)) is not None:
        declared: dict[str, int] = {}
        for found in DECLARED_STRING.finditer(text):
            declared.setdefault(found.group(1), found.end())
        for match in BASE_URL_NAME.finditer(text, named.start()):
            value = declared.get(match.group(1))
            if value is not None and not loopback(text, value):
                return match.span()
    written = BASE_URL_WRITE.search(text)
    return written.span() if written is not None else None


def _seeds(text: str) -> dict[str, list[tuple[int, int]]]:
    """The strings whose values may be a target's path, per path target."""
    homes = [(s, text[s[0] : s[1]]) for s in agent_spans(text)]
    claude = [s for s, named in homes if ".claude" in named or "CLAUDE_CONFIG_DIR" in named]
    seeds: dict[str, list[tuple[int, int]]] = {"settings": [], "mcp": [], "hooks": []}
    if claude:
        seeds["settings"] = [m.span() for m in SETTINGS_NAME.finditer(text)]
    if CURSOR.search(text):
        seeds["mcp"] = [m.span() for m in MCP_NAME.finditer(text)]
    if homes:
        seeds["hooks"] = [m.span() for m in HOOKS_NAME.finditer(text)]
    return seeds


class _ByteOffsets:
    """The UTF-8 byte offsets of character offsets in `text` (decoded with
    `surrogateescape`, so one undecodable byte is one character), for a set of offsets known
    in advance: one pass over the text in offset order (fix loop F2, R8-7). Encoding the whole
    prefix again for each seed was quadratic once one character wasn't ASCII (40,000
    `"settings.json"` literals after an `é` took 22 s)."""

    def __init__(self, text: str, offsets: Iterable[int]) -> None:
        self._bytes: dict[int, int] = {}
        ascii_text = text.isascii()
        at, size = 0, 0
        for offset in sorted(set(offsets)):
            if not ascii_text:
                size += len(text[at:offset].encode("utf-8", "surrogateescape"))
                at = offset
            self._bytes[offset] = offset if ascii_text else size

    def span(self, span: tuple[int, int]) -> tuple[int, int]:
        return self._bytes[span[0]], self._bytes[span[1]]


def _node(root: ts.Node, start: int, end: int) -> ts.Node | None:
    """The call or assignment that spans [start, end), or the smallest node there."""
    node = root.descendant_for_byte_range(start, max(start, end - 1))
    found = node
    while found is not None and found.type not in _CALLS:
        found = found.parent
    return found if found is not None else node
