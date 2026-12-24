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
HOME_VARIABLE: Final = re.compile(
    r"(?:\b(?:const|let|var)\s+|[,{]\s*)([\w$]+)\s*[=:]\s*(?:"
    + HOME_CALL
    + r"|(?:[\w$]+\.)?(?:get)?[Hh]ome(?:[Dd]ir(?:ectory)?)?\s*\(\s*\))"
)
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


def agent_spans(text: str) -> list[tuple[int, int]]:
    """Every expression in `text` that names an AI agent's user-wide configuration (the
    expressions `npm.install-persistence`'s `agent` form finds the first of, except an agent
    CLI's install command)."""
    spans = [m.span() for m in AGENT_PATH.finditer(text)]
    if XDG_HOME.search(text):
        spans += [m.span() for m in XDG_AGENT.finditer(text)]
    spans += [m.span() for m in AGENT_HOME_VARIABLE.finditer(text)]
    if (joined := home_joined(text)) is not None:
        spans += [m.span() for m in joined.finditer(text)]
    return sorted(set(spans))


def home_joined(text: str) -> re.Pattern[str] | None:
    """An agent directory joined to a variable `text` gives the home directory
    (`HOME_VARIABLE`): `join(home, ".claude")`, `${home}/.codex`, `home + "/.cursor"`; None
    when `text` has no such variable."""
    names = sorted({m.group(1) for m in HOME_VARIABLE.finditer(text)}, key=len, reverse=True)
    if not names:
        return None
    home = "(?:this\\.)?(?:" + "|".join(re.escape(n) for n in names) + ")"
    agent = "(?:" + AGENT + ")"
    return re.compile(
        rf"(?:join|resolve)\s*\(\s*{OVERRIDE}{home}{AGENT_ARG}"
        rf"|\$\{{\s*{home}\s*\}}[/\\]+{agent}"
        rf"|(?<![\w$.]){home}\s*\+\s*[\"'`][/\\]+{agent}"
    )
