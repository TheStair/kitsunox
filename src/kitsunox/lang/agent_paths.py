"""Where AI coding agents keep their user-wide configuration, as it appears in code: the
paths under the home directory (`~/.claude`, `join(os.homedir(), ".codex")`, Claude
Desktop's config file), a variable holding the home directory joined to an agent directory,
an agent's own configuration variable (`CLAUDE_CONFIG_DIR`), and XDG config homes.

Moved here from `npm.install-persistence` (its `agent` form) in step 4 W21a, so that Stage 3's
extractor can use the same expressions for runtime code (`lang.agent_writes`,
`code.agent-config-write`). Pure regular expressions over code text; nothing runs.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Final

# The directories (under the home directory) and files AI coding agents keep their user-wide
# configuration in. `.claude.json` is Claude Code's own user file.
AGENT: Final = (
    r"\.(?:claude|agents|codex|cursor|gemini|windsurf|opencode|qwen|kiro|qoder|openclaw|trae"
    r"|codeium|roo|cline|augment|copilot|factory|crush|goose|aider|kilocode|junie|hermes"
    r"|workbuddy|zcode|dsh)(?![\w-])"
    r"|\.config[/\\]+(?:opencode|crush|goose|github-copilot)(?![\w-])"
)
# A home-directory expression: `os.homedir()` (also minified, `l.homedir()`, `(0, os.homedir)()`;
# fix loop F5, R8-13: `require("os").homedir()`, `os.userInfo().homedir`),
# `process.env.HOME`/`USERPROFILE` (also `["HOME"]`).
HOME_CALL: Final = (
    r"(?:(?:[\w$]+|require\s*\(\s*[\"'`](?:node:)?os[\"'`]\s*\))\s*\.\s*)?homedir\s*\)?\s*\(\s*\)"
    r"|(?:[\w$]+\s*\.\s*)?userInfo\s*\(\s*\)\s*\.\s*homedir\b(?!\s*\()"
    r"|process\s*\.\s*env\s*(?:\.\s*(?:HOME|USERPROFILE)\b|\[\s*[\"'`](?:HOME|USERPROFILE)[\"'`]\s*\])"
)
SEP: Final = r"\s*,\s*[\"'`]"
# A caller's override in front of the home expression: `join(options.home ?? homedir(), ...)`.
OVERRIDE: Final = r"(?:[\w$.?]+\s*(?:\?\?|\|\|)\s*)?"
# The next argument of a `join`/`resolve` names an agent directory, also in a choice
# (`join(homedir(), target === "codex" ? ".codex" : ".agents", "skills")`).
AGENT_ARG: Final = r"\s*,[^,()\n]{0,60}?[\"'`](?:" + AGENT + ")"
# A path written out under the home directory, or joined to a home expression.
AGENT_PATH: Final = re.compile(
    r"[\"'`]~[/\\]+(?:" + AGENT + ")"
    r"|\$\{?HOME\}?[/\\]+(?:" + AGENT + ")"
    r"|%USERPROFILE%[/\\]+(?:" + AGENT + ")"
    r"|\$env:USERPROFILE[/\\]+(?:" + AGENT + ")"
    r"|\$\{\s*(?:" + HOME_CALL + r")\s*\}[/\\]+(?:" + AGENT + ")"
    # `os.homedir() + "/.claude/settings.json"` (fix loop F5, R8-13); anchored at a word's
    # start, so the optional receiver is read once per word.
    r"|(?<![\w$])(?:" + HOME_CALL + r")\s*\+\s*[\"'`][/\\]+(?:" + AGENT + ")"
    r"|(?:join|resolve)\s*\(\s*"
    + OVERRIDE
    + r"(?:"
    + HOME_CALL
    + r")(?:\s*\|\|\s*[\"'`]{2})?"
    + AGENT_ARG
    + r"|(?:join|resolve)\s*\(\s*(?:"
    + HOME_CALL
    + r")"
    + SEP
    + r"(?:Library|AppData|\.config)"
    r"[^\"'`]{0,40}[\"'`](?:\s*,\s*[\"'`][^\"'`]{0,40}[\"'`]){0,3}\s*,\s*[\"'`](?:Claude|Code)[\"'`]"
    r"|claude_desktop_config\.json"
)
# A variable given the home directory: `const home = os.homedir()`, `let e = l.homedir()`,
# `const HOME = process.env.HOME || os.homedir()`.
_HOME_VALUE: Final = (
    r"[=:]\s*(?:" + HOME_CALL + r"|(?:[\w$]+\.)?(?:get)?[Hh]ome(?:[Dd]ir(?:ectory)?)?\s*\(\s*\))"
)
HOME_VARIABLE: Final = re.compile(r"(?:\b(?:const|let|var)\s+|[,{]\s*)([\w$]+)\s*" + _HOME_VALUE)
# An agent's own user-wide configuration directory, from its environment variable.
AGENT_HOME_VARIABLE: Final = re.compile(
    r"(?:\benv\s*\.\s*|\benv\s*\[\s*[\"'`]|\$\{?|%)"
    r"(?:CLAUDE_CONFIG_DIR|CODEX_HOME|GEMINI_CLI_HOME|CURSOR_CONFIG_DIR|OPENCODE_CONFIG_DIR)\b"
)

# The XDG config home (`$XDG_CONFIG_HOME`, else `~/.config`) and an agent that keeps its
# user configuration there (`join(configHome, "opencode", "skills")`).
XDG_AGENT: Final = re.compile(
    r"(?:join|resolve)\s*\([^()\n]{0,80},\s*[\"'`](?:opencode|crush|goose|github-copilot)[\"'`]"
)
XDG_HOME: Final = re.compile(
    r"XDG_CONFIG_HOME[\s\S]{0,400}?(?:join|resolve)\s*\(\s*(?:" + HOME_CALL + r")[^()\n]{0,60}?"
    r"[\"'`]\.config[\"'`]"
)


# Where `AGENT_PATH` and `AGENT_HOME_VARIABLE` can match (2026-12-30): both start in ways the
# regex engine can't skip ahead to (a quote, any word before `homedir()`), and trying them at
# every character of a bundle was a tenth of its analysis. Each pattern below is only literals,
# holds every start of its expression, and none of its literals starts inside another, so
# trying the expression at these places finds the same spans (`_spans`). The one start it
# can't give is the word before a home call that is followed by `+`: a text with `_HOME_PLUS`
# is searched whole, as before.
_AGENT_PATH_STARTS: Final = re.compile(
    r"\"~|'~|`~|\$\{|\$HOME|\$env:|%USERPROFILE%|join|resolve|claude_desktop_config"
)
_HOME_PLUS: Final = re.compile(
    r"homedir\s*(?:\)?\s*\(\s*\)\s*)?\+|(?:HOME|USERPROFILE)\s*(?:[\"'`]\s*\]\s*)?\+"
)
_HOME_VARIABLE_NAMES: Final = (
    "CLAUDE_CONFIG_DIR", "CODEX_HOME", "GEMINI_CLI_HOME", "CURSOR_CONFIG_DIR",
    "OPENCODE_CONFIG_DIR",
)  # fmt: skip
_HOME_VARIABLE_STARTS: Final = re.compile(r"env\s*[.\[]|\$\{?[CGO]|%[CGO]")


def _spans(
    pattern: re.Pattern[str], starts: re.Pattern[str], text: str, *, whole: bool = False
) -> list[tuple[int, int]]:
    """The spans of `pattern.finditer(text)`: tried only where `starts` matches, unless
    `whole`."""
    if whole:
        return [m.span() for m in pattern.finditer(text)]
    out: list[tuple[int, int]] = []
    end = 0
    for start in starts.finditer(text):
        if start.start() >= end and (found := pattern.match(text, start.start())):
            out.append(found.span())
            end = found.end()
    return out


def agent_spans(text: str) -> list[tuple[int, int]]:
    """Every expression in `text` that names an AI agent's user-wide configuration (the
    expressions `npm.install-persistence`'s `agent` form finds the first of, except an agent
    CLI's install command)."""
    spans = _spans(AGENT_PATH, _AGENT_PATH_STARTS, text, whole=bool(_HOME_PLUS.search(text)))
    if XDG_HOME.search(text):
        spans += [m.span() for m in XDG_AGENT.finditer(text)]
    if any(name in text for name in _HOME_VARIABLE_NAMES):
        spans += _spans(AGENT_HOME_VARIABLE, _HOME_VARIABLE_STARTS, text)
    if (joined := home_joined(text)) is not None:
        spans += [m.span() for m in joined.finditer(text)]
    return sorted(set(spans))


_GIVEN_HOME: Final = re.compile(_HOME_VALUE)
_DECLARES: Final = ("const", "let", "var")


def _home_variables(text: str) -> set[str]:
    """The names `HOME_VARIABLE` finds in `text`, found from the values they are given: tried
    at every `,` and `{` of a bundle, the expression was a thirtieth of its analysis
    (2026-12-30). It matches at the one start its name and `=` or `:` leave (`_name_start`),
    and no two matches overlap, so trying it before each value finds every name."""
    names: set[str] = set()
    for value in _GIVEN_HOME.finditer(text):
        start = _name_start(text, value.start())
        if start is not None and (found := HOME_VARIABLE.match(text, start)):
            names.add(found.group(1))
    return names


def _name_start(text: str, at: int) -> int | None:
    """Where a declaration or an object's or list's item that names what the `=` or `:` at
    `at` gives a value starts: its `const`, `let` or `var`, or the `,` or `{` before the name."""
    end = _back(text, at, str.isspace)
    name = _back(text, end, lambda char: char.isalnum() or char in "_$")
    start = _back(text, name, str.isspace)
    if name == end or start == 0:
        return None
    if text[start - 1] in ",{":
        return start - 1
    word = next((w for w in _DECLARES if text.endswith(w, 0, start)), None)
    return start - len(word) if word is not None and start < name else None


def _back(text: str, at: int, takes: Callable[[str], bool]) -> int:
    while at > 0 and takes(text[at - 1]):
        at -= 1
    return at


def home_joined(text: str) -> re.Pattern[str] | None:
    """An agent directory joined to a variable `text` gives the home directory
    (`HOME_VARIABLE`): `join(home, ".claude")`, `${home}/.codex`, `home + "/.cursor"`; None
    when `text` has no such variable."""
    names = sorted(_home_variables(text), key=len, reverse=True)
    if not names:
        return None
    home = "(?:this\\.)?(?:" + "|".join(re.escape(n) for n in names) + ")"
    agent = "(?:" + AGENT + ")"
    return re.compile(
        rf"(?:join|resolve)\s*\(\s*{OVERRIDE}{home}{AGENT_ARG}"
        rf"|\$\{{\s*{home}\s*\}}[/\\]+{agent}"
        rf"|(?<![\w$.]){home}\s*\+\s*[\"'`][/\\]+{agent}"
    )
