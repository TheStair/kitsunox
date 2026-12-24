"""Install code that changed (or is new) downloads code from outside the npm registry (Stage 3).

Install code (a hook or a file it runs; never a command the user starts) that fetches files,
scripts or binaries that are not in the registry tarball, whoever hosts them: a vendor's `curl
... | bash` installer of another product, a third-party runtime (python-build-standalone,
CPython), browsers (`playwright install`, `@puppeteer/browsers install` started by the
package's own hook), models or data from another project, another project's release binary (a
wrapper that installs Caddy, cloudflared or Mutagen), `pip`, `cargo`, `go` or `gem install`,
`npx <package>` of a package that isn't a dependency, and **the package's own binary from its
own GitHub release or CDN** (cargo-dist, goreleaser and similar downloaders), checksum or not.
The payload is outside the tarball: neither the static rules nor the tarball-vs-repo comparison
see it. Not a download: the binary in the tarball, the package's own platform packages on the
npm registry (`optionalDependencies`, esbuild-style, also a fallback that fetches such a
package's tarball from the registry), and a declared dependency's own install script, which
npm runs by itself and this rule never reads.

**Only new or changed install code** (v7, step 4 W11, decision 0035): no finding when
installing the version runs exactly what installing its previous release ran
(`CodeChange.install_unchanged is True`: the same `funnel.install_fingerprint` over the install
files, hook commands, `binding.gyp` commands and the registry's hooks). A new package, a
version whose previous release couldn't be compared (None) and changed install code (False)
are read as before. The rule reports a change in what installing the package does, not a state
it has been in since an earlier release: an unchanged `npx only-allow pnpm` hook was reported
on every release (72% of the 24-run window's reports were decided by this rule alone, and in
96.8% of those the install code was the previous release's). Blind spot, recorded in decision
0035: a payload swapped on the server behind an unchanged URL is not seen (the rule only
repeated the report before; it never read the payload).

**Form continuity** (v9, step 4 W15, option P): on an update with a base, a finding whose
forms are only `own`, `prebuilt`, `tool` or `guard` (`CONTINUED_FORMS`) is LOW, weight 1 (not
in `GENERIC_LOW`), when the previous release's install code already downloaded the same way
(`continued`): `downloads()` run on the base's install files and manifest finds every one of
those forms; for `own`, the package's identity (`identity`: its repository URL, its homepage's
host and the author's and maintainers' names that make a GitHub account `own`) is the previous
release's; for `tool`, every tool word (`tool_word`: `playwright`, `pip`, `cargo`, ...) was
there. Not a list of trusted hosts: whoever controls a release sets its `repository`, but not
the history before it. `fetch`, `downloader`, `npx`, `npm` and `exe`, a new package, a base
whose install code is unknown and a changed identity stay MEDIUM. Since v10 a package tool
must also fetch what it fetched (`tool_command`) and a prebuilt come from the same `repository`
and `binary` (`prebuilt_source`); since v11 a tool's constant argument is read as its value,
a prebuilt's `config` counts, and the install code may name no download host its previous
release's didn't (`download_hosts`); since v13 on a host that serves anyone's files the
account counts too (`download_key`: `github.com/kxorg` is not `github.com/evil`).

The forms (`FORM_TEXT`), each its own so they can be weighed apart:

- **`fetch`**: a download from a third-party host: a `curl`/`wget`/PowerShell command (in a
  shell script, not one captured into a variable that stays data, v5), or a download URL
  (`DOWNLOAD_URL`: a release asset or the release API, a raw repository file, an archive,
  binary or script, a `/dist/` path) in install code that reaches the network;
- **`own`**: the same from the package's own sources (`download_source`): its declared
  repository or any repository of its GitHub owner, its `homepage`'s host (agent H's
  `install_shapes._own_kind`), its vendor's host (`vendor_host`: `@abacus-ai/cli` from
  `static.abacus.ai`), the author's own GitHub account, a GitHub owner the code builds at run
  time, or cargo-dist's `artifactDownloadUrls`;
- **`prebuilt`**: `prebuild-install` or `node-pre-gyp install`, which download a native
  prebuilt from the package's release host;
- **`tool`**: a command that fetches third-party code itself (`TOOL`): `playwright install`,
  `@puppeteer/browsers install`, `camoufox fetch`, `pip install`, `cargo install`, `go install`,
  `gem install`, `skills add`, `huggingface-cli download`, `webdriver-manager update` (v2:
  Protractor's manager fetches browser drivers);
- **`npx`**: `npx`, `pnpx`, `bunx`, `pnpm dlx`, `yarn dlx` or `npm exec` of a package that is
  neither the package itself nor a dependency installed with it (`dependencies`,
  `optionalDependencies`, `peerDependencies`, bundled): npx downloads and runs it;
- **`guard`**: the same for a package-manager guard (`npx only-allow pnpm`), apart so it can
  be dropped on its own (`GUARDS_COUNT`);
- **`npm`**: `npm install <name>` of packages that are not dependencies (`98router`'s runtime
  under `~/.9router`).

It reads what `npm.install-persistence` reads, the same way (`install_persistence.code_text`):
the install files (JavaScript and TypeScript with comments and messages blanked; shell,
PowerShell and batch scripts with comment and `echo` lines blanked) and the install hooks'
command lines (`echo` messages blanked, a fallback that runs only when a shipped file is
missing cut: `test -f dist/index.js || npx tsc`, and code passed inline to `node -e` blanked,
since it is read as JavaScript in its own file: v4). In JavaScript a command string counts only
when it is handed to a runner (`lang.javascript.handed_to_runner`), never when it is printed,
kept in a table or written into a file. A URL in a message is blanked already; a URL the code
keeps (a constant, a table of release assets) counts when the install code reaches the
network; a command word in a JavaScript string that is only shown or kept as data is no sign
that it does (v2).

MEDIUM, weight 3 (LOW, weight 1 for form continuity), and never explained away:
`npm.install-explained` explains the install rules only, and since v5 no download shape at all
(S2, S6 removed). Measured in `docs/stages/ast.md`, `docs/proposals/precision-round6-R.md` and
decision 0035."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity
from kitsunox.core.rules import BaseRule
from kitsunox.ecosystems.npm.install import BIN_PACKAGES as BIN_PACKAGES
from kitsunox.ecosystems.npm.install import declared as declared
from kitsunox.ecosystems.npm.install import hook_paths, inline_blanked, resolve, virtual_path
from kitsunox.ecosystems.npm.rules.install_persistence import (
    SCRIPT_SUFFIXES,
    code_text,
    install_change,
)
from kitsunox.ecosystems.npm.rules.install_shapes import URL, _home_host, _own_kind, own_repo
from kitsunox.ecosystems.npm.rules.metadata import INSTALL_HOOKS, scripts, snippet
from kitsunox.lang.javascript import (
    Capability,
    ExportReach,
    handed_to_runner,
    language_for,
    load_specifiers,
    shown_or_kept,
)
from kitsunox.lang.shell import fetched_as_data, in_string, mask_script_messages
from kitsunox.stages.ast import CodeChange, Profile
from kitsunox.util.volatile import masked

MAX_SHOWN: Final = 3
# POSIX shell scripts, where `lang.shell.fetched_as_data` reads a `curl`/`wget` capture (v5).
SHELL_SUFFIXES: Final = (".sh", ".bash", ".zsh")
SNIPPET_RADIUS: Final = 70

# Where a command starts: the start of a string or a line, or after `&&`, `||`, `;`, `|`, `(`,
# `$(`; a sentence naming one ("Install it with: pip install x") doesn't start a command. What
# may come before the tool (v15, fix loop F4, K-1): `sudo`, and environment assignments, bare
# or through `env` / `cross-env` (`PLAYWRIGHT_DOWNLOAD_HOST=<url> npx playwright install`,
# `npm_config_<x>_binary_host=<url> prebuild-install`, `CI=1 npx <package>`).
# Possessive and bounded (review round 1 of the fix loop): `(A=x` repeated without a space
# backtracked over the rest of the text at every `(`, 1 s per pattern for 32 KB. Review round 2:
# unbounded again but linear, as no part of the prefix may run over a place a command starts
# that a later match would read again: a value is one quoted string, one `$(...)` holding no
# parenthesis, or a bare run that stops at a quote, `;`, `&`, `|`, `(` or a space, and the
# prefix stays on its line. Past round 1's bounds (a value over 1,024 characters, 9
# assignments, 17 flags) the command after them was not read at all, and a value ran 1,024
# characters past each `(` of `(A=(A=...`. `env`'s `-u NAME` and `-C DIR` take their argument
# (`env -u X npx y` was no command start).
_VALUE_CHAR: Final = r"(?:[^\s\"'`;&|($]|\$(?!\())"
_ASSIGNMENT: Final = (
    r"[A-Za-z_][A-Za-z0-9_]*+="
    r"(?:\"[^\"\n]*+\"|'[^'\n]*+'|\$\([^()\n]*+\)|" + _VALUE_CHAR + r"*+)[ \t]++"
)
_FLAG: Final = r"-[^\s\"'`;&|(]++"
_FLAGS: Final = r"[ \t]++(?:(?:-[uC][ \t]++" + _VALUE_CHAR + r"++|" + _FLAG + r")[ \t]++)*+"
_PREFIX: Final = (
    r"(?:sudo" + _FLAGS + r"|(?:env|cross-env(?:-shell)?)" + _FLAGS + r"|" + _ASSIGNMENT + r")*+"
)
# A line's start takes only its own indentation (review round 1: `^\s*` ran over every blank
# line after it from each line start, quadratic in a run of blank lines; the next line's
# start matches the command there).
_START: Final = r"(?:^[ \t]*+|(?:[\"'`]|&&|\|\||[;|(]|\$\()\s*+)" + _PREFIX
_URL: Final = r"https?://[^\s\"'`)<>\\|;]+"
# A download command with a literal URL: curl, wget, PowerShell's web cmdlets and WebClient.
FETCH_COMMAND: Final = re.compile(
    _START
    + r"(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer)(?:\.exe)?"
    r"\s[^\n|;&]{0,300}?[\"']?(" + _URL + r")"
    r"|\.Download(?:File|String|Data)(?:Async)?\s*\(\s*[\"']?(" + _URL + r")",
    re.MULTILINE | re.IGNORECASE,
)
_Q: Final = r"[\"'`]"
# The same as an argument list: `spawn("curl", ["-fsSL", url])` with a literal URL.
FETCH_ARGV: Final = re.compile(
    _Q + r"(?:curl|wget)" + _Q + r"\s*,\s*\[\s*(?:" + _Q + r"[^\"'`\n]{0,80}" + _Q
    + r"\s*,\s*){0,8}" + _Q + "(" + _URL + ")"
)  # fmt: skip
# Commands that fetch third-party code themselves. `webdriver-manager update` (v2, round 8 R):
# Protractor's driver manager downloads chromedriver, geckodriver and the Selenium server
# from their projects' hosts (`@percy/protractor@2.0.4-beta.0`'s `install` hook).
_TOOLS: Final = (
    r"(?:(?:npx|pnpx|bunx|pnpm\s+(?:exec|dlx)|yarn(?:\s+dlx)?|npm\s+exec)\s+(?:-\S+\s+)*)?"
    r"(?:(?:@playwright/test|playwright(?:-core|-chromium)?|patchright)\s+install"
    r"|(?:@puppeteer/)?browsers\s+install|puppeteer\s+browsers\s+install"
    r"|camoufox(?:-js)?\s+fetch"
    r"|(?:python[\d.]*\s+-m\s+)?pip[\d.]*\s+install|pipx\s+install|uv\s+(?:pip|tool)\s+install"
    r"|cargo\s+(?:install|binstall)|go\s+(?:install|get)|gem\s+install"
    r"|skills\s+add|(?:huggingface-cli|hf)\s+download"
    r"|webdriver-manager\s+update)\b"
)
TOOL: Final = re.compile(_START + _TOOLS, re.MULTILINE | re.IGNORECASE)
# As an argument list: `spawnSync("npx", ["playwright", "install", "chromium"])`,
# `spawn(python, ["-m", "pip", "install", ...])`, `execFile("cargo", ["install", x])`.
TOOL_ARGV: Final = re.compile(
    _Q + r"(?:playwright(?:-core)?|pip[\d.]*|pipx|cargo|gem)" + _Q + r"\s*,\s*\[?\s*" + _Q
    + r"install" + _Q
    + r"|" + _Q + r"skills" + _Q + r"\s*,\s*" + _Q + r"add" + _Q
    + r"|" + _Q + r"-m" + _Q + r"\s*,\s*" + _Q + r"pip" + _Q + r"\s*,\s*" + _Q + r"install" + _Q
    + r"|" + _Q + r"go" + _Q + r"\s*,\s*\[\s*" + _Q + r"(?:install|get)" + _Q
)  # fmt: skip
# Native prebuilt downloaders: they fetch the package's prebuilt from its release host.
PREBUILT: Final = re.compile(
    _START + r"(?:npx\s+(?:-\S+\s+)*)?(?:prebuild-install|(?:@mapbox/)?node-pre-gyp\s+install)\b",
    re.MULTILINE | re.IGNORECASE,
)
# Playwright's CLI run by path (`run(process.execPath, [cli, "install", "chromium"])`).
BROWSER_ARGV: Final = re.compile(
    _Q + r"install" + _Q + r"\s*,\s*(?:" + _Q + r"--?[\w-]+" + _Q + r"\s*,\s*)*" + _Q
    + r"(?:chromium(?:-headless-shell)?|firefox|webkit|chrome|msedge)" + _Q
)  # fmt: skip
# Install code that reaches the network without the `network` capability: through `curl` or
# `wget` in a child process, PowerShell, the global `fetch` (also passed on: `fetchImpl =
# fetch`, `@qwen-code/cua-sdk`), or an HTTP client package (`follow-redirects`'s `https`,
# `@ghyper9023/u2secure`).
HTTP_PACKAGES: Final = (
    r"follow-redirects|axios|got|node-fetch|undici|request|needle|superagent|make-fetch-happen"
    r"|cross-fetch|minipass-fetch|phin|simple-get|download|ky|bent|wretch"
)
NETWORK_TEXT: Final = re.compile(
    r"\bcurl\b|\bwget\b|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|DownloadFile|\bfetch\b"
    r"|(?:\brequire\s*\(\s*|\bfrom\s+|\bimport\s*\(\s*)[\"'`](?:"
    + HTTP_PACKAGES
    + r")(?:/[^\"'`]*)?[\"'`]",
    re.IGNORECASE,
)
# A template expression in a URL (`https://github.com/${repo()}/releases`): read as one
# placeholder, so the URL isn't cut at its parenthesis.
_EXPRESSION: Final = re.compile(r"\$\{[^{}\n]{1,80}\}")
# A Windows executable or installer started at install: a `.exe`/`.msi` run by the hook line or
# a script, `msiexec`, PowerShell's `Start-Process` of one; the shells and `node` that run
# install code are not.
# Windows' own tools and the toolchains a build calls are not an installer
# (`where.exe` to find a binary, `7z.exe` in a `case`, `icacls.exe`, `cargo.exe`).
_SHELLS: Final = (
    r"(?:powershell|pwsh|cmd|node|bash|sh|wsl|conhost|where|7z|7za|cargo|rustc|rustup|git"
    r"|icacls|reg|tar|curl|taskkill|tasklist|npm|npx|python|py|java|dotnet|code|explorer"
    r"|whoami|attrib|robocopy|xcopy|findstr)\.exe"
)
EXE_COMMAND: Final = re.compile(
    _START + r"(?:\.[/\\]|[\w$%{}.-]+[/\\])*(?!" + _SHELLS + r")[\w.-]+\.(?:exe|msi)\b"
    r"|\bmsiexec(?:\.exe)?\s+/[iap]|\bStart-Process\b[^\n]{0,80}?(?:\.exe|\.msi|\$\w*setup)",
    re.MULTILINE | re.IGNORECASE,
)  # fmt: skip
# In JavaScript: a variable given a `.exe`/`.msi` path in the package (`__dirname`, a relative
# path) that a runner is then given.
EXE_VARIABLE: Final = re.compile(
    r"\b(?:const|let|var)\s+([\w$]+)\s*=[^;\n]{0,200}?(?:__dirname|import\.meta|[\"'`]\.\.?/)"
    r"[^;\n]{0,200}?[\w-]\.(?:exe|msi)[\"'`]"
)
# A hook command that runs only when a file the package ships is missing.
FILE_FALLBACK: Final = re.compile(
    r"(?:\btest\s+-[ef]\s+|\[\s+-[ef]\s+)[^|&;]*?\]?\s*\|\|[^;&]*", re.IGNORECASE
)
# An `echo` whose quoted message spans lines in a hook command.
HOOK_ECHO: Final = re.compile(r"""\becho\s+(?:-\w+\s+)*(?:'[^']*'|"(?:[^"\\]|\\.)*")""")
# Where a `#` comment (YAML, TOML, shell, PowerShell) starts: `#` at the start of a line or
# after a space, then a space. Blanked before the URL form (v8): a `$schema` URL in a YAML
# comment kept in a JavaScript template is no download. A JavaScript private name (`#x`) has
# no space after its `#`. Which of these are comments is `_hash_comments`' (v12).
HASH_COMMENT: Final = re.compile(r"(?:^|(?<=\s))#[ \t]", re.MULTILINE)
# In JavaScript (v10) a `#` comment (of a YAML or TOML document kept in a string) ends at the
# line's end or at the first quote: a quote closes the string the `#` is in.
_JS_COMMENT_END: Final = re.compile(r"[\n\"'`]|\Z")
_QUOTE: Final = re.compile(r"[\"'`]")
# A bare executable name in an `[exe]` match (no directory part).
_EXE_NAME: Final = re.compile(r"([\w.-]+\.(?:exe|msi))\b", re.IGNORECASE)
# A runner of a package from the registry, and the package it runs.
_NPX: Final = r"(?:npx|pnpx|bunx|pnpm\s+dlx|yarn\s+dlx|npm\s+exec|bun\s+x)"
_PACKAGE: Final = r"(@?[a-z0-9][\w.-]*(?:/[\w.-]+)?)"
NPX: Final = re.compile(
    _START + _NPX + r"\s+(?:(?:-y|--yes|-q|--quiet|--no-install|--prefer-offline)\s+)*"
    r"(?:--\s+)?" + _PACKAGE,
    re.MULTILINE | re.IGNORECASE,
)
NPX_ARGV: Final = re.compile(
    _Q + r"(?:npx|pnpx|bunx)" + _Q + r"\s*,\s*\[\s*(?:" + _Q + r"-[\w-]+" + _Q + r"\s*,\s*)*"
    + _Q + _PACKAGE + _Q,
    re.IGNORECASE,
)  # fmt: skip
# `npm install <names>` (also `npm i`, `npm add`), with the names it installs.
NPM_INSTALL: Final = re.compile(
    _START + r"npm\s+(?:install|i|add)\s+((?:[^\s\"'`;&|]+\s*){1,12})",
    re.MULTILINE | re.IGNORECASE,
)
NPM_INSTALL_ARGV: Final = re.compile(
    _Q + r"npm" + _Q + r"\s*,\s*\[\s*" + _Q + r"(?:install|i|add)" + _Q
    + r"((?:\s*,\s*" + _Q + r"[^\"'`\n]{1,100}" + _Q + r"){1,12})"
)  # fmt: skip
# Package-manager guards (`npx only-allow pnpm`): the same download, reported as their own form
# (`guard`) so it can be dropped on its own (`GUARDS_COUNT`).
GUARDS: Final = frozenset({"only-allow"})
GUARDS_COUNT: Final = True
# Packages npm brings with it: `npx node-gyp` needs no download.
NPM_BUNDLED: Final = frozenset({"node-gyp", "npm", "npx", "corepack"})
# What a download URL looks like: a release asset or the release API, a raw repository file,
# an archive, binary or script, a `/dist/` path, a Hugging Face file.
DOWNLOAD_URL: Final = re.compile(
    r"/releases/(?:download|latest)\b|/releases\b(?!/tag/)|//raw\.githubusercontent\.com/"
    r"|//codeload\.github\.com/|/archive/|/resolve/"
    r"|\.(?:tar\.gz|tgz|tar\.xz|txz|tar\.bz2|tar|zip|7z|gz|xz|bz2|zst|exe|msi|dmg|pkg|deb|rpm"
    r"|appimage|jar|whl|sh|ps1|bin|node|so|dylib|dll|gguf|onnx|safetensors|wasm|sql)(?:[?#]|$)"
    r"|/dist/|/dl(?:/|$)"
    r"|^https?://(?:dl|download|downloads|releases?|cdn|get)\.",
    re.IGNORECASE,
)
# Hosts that are never a download of code from outside the registry: the npm registry and its
# mirrors, the local machine.
REGISTRY_HOSTS: Final = frozenset(
    {
        "registry.npmjs.org",
        "registry.npmmirror.com",
        "registry.npm.taobao.org",
        "registry.yarnpkg.com",
        "localhost",
        "127.0.0.1",
        "0.0.0.0",  # noqa: S104 (a host name compared, nothing bound)
    }
)
# A registry tarball path, whatever the host (`${registry}/@kx/tool-linux-x64/-/...tgz`).
REGISTRY_TARBALL: Final = re.compile(r"/-/[^/]+\.tgz(?:[?#]|$)", re.IGNORECASE)
# Labels that say nothing about whose host it is.
_GENERIC_LABELS: Final = frozenset(
    {
        "www", "cdn", "static", "download", "downloads", "dl", "get", "releases", "release",
        "api", "assets", "files", "registry", "npm", "repo", "cli", "app", "dev", "docs", "com",
        "net", "org", "io",
    }
)  # fmt: skip
_SECOND_LEVEL: Final = frozenset({"co", "com", "net", "org", "gov", "ac", "edu"})
_ALNUM: Final = re.compile(r"[^a-z0-9]")
MIN_TOKEN: Final = 4
_GITHUB_OWNER: Final = re.compile(
    r"https?://(?:(?:www\.)?github\.com|api\.github\.com/repos|raw\.githubusercontent\.com"
    r"|codeload\.github\.com)/([^/?#]+)",
    re.IGNORECASE,
)


def _host(url: str) -> str:
    u = url.lower()
    return u.split("/")[2].split(":")[0].split("@")[-1] if u.count("/") >= 2 else ""


def _main_label(host: str) -> str:
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL and len(labels[-1]) == 2:
        return labels[-3]
    return labels[-2] if len(labels) >= 2 else host


def organisation_names(manifest: Mapping[str, Any], name: str) -> set[str]:
    """Names the package's own organisation goes by, letters and digits only: its scope (or
    its name, unscoped), its GitHub repository's owner, and its homepage's main domain label."""
    names = set()
    if name.startswith("@"):
        names.add(_ALNUM.sub("", name[1:].split("/", 1)[0].lower()))
    else:
        names.add(_ALNUM.sub("", name.lower()))
    if (repo := own_repo(manifest)) is not None:
        names.add(_ALNUM.sub("", repo[0]))
    if (home := _home_host(manifest)) is not None:
        names.add(_ALNUM.sub("", _main_label(home)))
    return {n for n in names if len(n) >= MIN_TOKEN}


def vendor_host(host: str, manifest: Mapping[str, Any], name: str) -> bool:
    """Whether `host` belongs to the package's own organisation: its main domain label is one
    of `organisation_names`, or starts or ends one (`abacus` in `abacusai`, `statuz` in
    `statuzcli`)."""
    if not host or "${" in host:
        return False
    label = _ALNUM.sub("", _main_label(host))
    if len(label) < MIN_TOKEN or label in _GENERIC_LABELS:
        return False
    return any(
        label == n or n.startswith(label) or n.endswith(label) or label.startswith(n)
        for n in organisation_names(manifest, name)
    )


def github_owner(url: str) -> str | None:
    """The GitHub account a GitHub URL points into (lower case), or None."""
    match = _GITHUB_OWNER.match(url)
    return match.group(1).lower() if match else None


def _author_names(manifest: Mapping[str, Any]) -> set[str]:
    """The `author`'s and `maintainers`' names and their `url`s' GitHub accounts, as GitHub
    account names could be (`Tai Kimura` -> `tai-kimura`)."""
    people = [manifest.get("author")]
    maintainers = manifest.get("maintainers")
    if isinstance(maintainers, list):
        people += maintainers
    names: set[str] = set()
    for person in people:
        if isinstance(person, str):
            text, url = person.split("<", 1)[0].split("(", 1)[0], person
        elif isinstance(person, dict):
            text, url = str(person.get("name") or ""), str(person.get("url") or "")
        else:
            continue
        if len(text.strip()) >= MIN_TOKEN:
            names.add(re.sub(r"\s+", "-", text.strip().lower()))
        if (owner := github_owner(url.strip("() "))) is not None:
            names.add(owner)
    return names


def download_source(url: str, manifest: Mapping[str, Any], name: str) -> str | None:
    """Where a download from `url` comes from: None when it is no download of code from
    outside the registry (the npm registry or a mirror, a registry tarball path, the local
    machine, a page link, a host the code builds at run time); 'own' for the package's own
    sources (its repository or its owner's other repositories, its homepage's host, GitHub's
    asset hosts, its vendor's host, the author's GitHub account, a GitHub owner the code builds
    at run time); 'third-party' otherwise."""
    host = _host(url)
    if not host or "$" in host or host in REGISTRY_HOSTS or REGISTRY_TARBALL.search(url):
        return None
    kind = _own_kind(url, own_repo(manifest), _home_host(manifest))
    if kind in ("registry", "page"):
        return None
    if kind is not None:
        return "own"
    owner = github_owner(url)
    if owner is not None and ("$" in owner or owner in _author_names(manifest)):
        return "own"
    return "own" if vendor_host(host, manifest, name) else "third-party"


def _foreign_package(package: str, manifest: Mapping[str, Any], name: str) -> bool:
    """A package `npx` (or `npm install`) would have to download: not this package, not one
    npm brings, not a dependency (directly or through a known bin name)."""
    package = package.lower()
    if package.startswith("@") and package.count("@") > 1:
        package = "@" + package[1:].split("@", 1)[0]
    elif not package.startswith("@"):
        package = package.split("@", 1)[0]
    if not package or package.startswith((".", "/")) or package == name.lower():
        return False
    deps = declared(manifest)
    return (
        package not in NPM_BUNDLED
        and package not in deps
        and BIN_PACKAGES.get(package, package) not in deps
    )


def _npm_names(text: str) -> list[str]:
    return [
        token
        for token in re.split(r"[\s,\"'`]+", text)
        if token and not token.startswith("-") and "=" not in token and "$" not in token
    ]


def hook_text(command: str) -> str:
    """A hook command line as the rule reads it: `echo` messages blanked (also those spanning
    lines), and a fallback that runs only when a shipped file is missing cut."""
    text = HOOK_ECHO.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), command)
    return FILE_FALLBACK.sub("", mask_script_messages(text))


def install_texts(
    install_files: Mapping[str, bytes], manifest: Mapping[str, Any]
) -> dict[str, str]:
    """What the rule reads, as path -> text: the install files (`code_text`: comments and
    messages blanked) and the manifest's install hooks as `package.json:scripts.<hook>`
    (`hook_text`; code passed to `node -e` blanked, it is read once, as the JavaScript it is,
    v4)."""
    texts = {
        path: code_text(path, data)
        for path, data in sorted(install_files.items())
        if language_for(path) is not None or path.lower().endswith(SCRIPT_SUFFIXES)
    }
    declared_scripts = scripts(manifest)
    for hook in INSTALL_HOOKS:
        if command := declared_scripts.get(hook, "").strip():
            command = inline_blanked(command, install_files, hook)
            texts[f"package.json:scripts.{hook}"] = hook_text(command)
    return texts


# (form, path, 1-based line, text around it, key): the key is the tool word (`tool_word`) of
# a `tool` match, empty for the other forms.
Found = tuple[str, str, int, str, str]


def downloads(
    install_files: Mapping[str, bytes],
    manifest: Mapping[str, Any],
    name: str,
    network: bool,
    *,
    shipped: frozenset[str] | None = None,
    at_load: Mapping[str, Sequence[tuple[int, str]]] | None = None,
) -> list[Found]:
    """What the install code and hook command lines download from outside the npm registry,
    as (form, path, 1-based line, text around it, tool word; `Found`). `network` is whether
    the install code reaches the network (URLs it keeps count only then).

    `shipped` (the package's file paths) and `at_load` (per install file, the (line, text) of
    each command that runs when the file is loaded, `Profile.commands`) narrow two forms (v8);
    None reads as v7 did. An `[exe]` with no directory part (`codex.exe`, found on PATH) counts
    only when the package ships a file of that name or the install code downloads one. An
    `[npx]` in a file the install code only loads (not one a hook runs) counts only when it
    runs at load, or (v12) when install code may call into the file (`called_into`)."""
    texts = install_texts(install_files, manifest)
    found: list[Found] = []
    network = network or any(
        _network_text(path, text, install_files.get(path)) for path, text in texts.items()
    )
    entries = hook_paths(manifest)
    for path, text in texts.items():
        loaded_only = (
            at_load is not None
            and path in install_files
            and language_for(path) is not None
            and not virtual_path(path)
            and path not in entries
        )
        found += _text_downloads(
            path,
            text,
            install_files.get(path),
            manifest,
            name,
            network,
            at_load=at_load.get(path, ()) if at_load is not None and loaded_only else None,
            exe=lambda word: exe_runs(word, shipped, texts),
            called=_called(path, install_files, texts, _Own(manifest, name)),
        )

    urls = manifest.get("artifactDownloadUrls")  # cargo-dist's installer downloads these
    if network and isinstance(urls, list):
        for url in urls:
            if isinstance(url, str) and download_source(url, manifest, name) is not None:
                found.append(
                    ("own", "package.json:artifactDownloadUrls", 1, snippet(url) or url, "")
                )
                break
    if network and not any(f[0] in ("fetch", "own") for f in found):
        found += _downloader(texts, install_files)
    return found


# NETWORK_TEXT's command words (not `fetch`, not an HTTP client's import).
COMMAND_WORD: Final = re.compile(
    r"curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|DownloadFile", re.IGNORECASE
)


def _network_text(path: str, text: str, data: bytes | None) -> bool:
    """Whether the install text reaches the network by its words (`NETWORK_TEXT`). In
    JavaScript, a command word (`curl`, `wget`, PowerShell's cmdlets) in a string that is only
    shown or kept as data (`lang.javascript.shown_not_run`) doesn't count: `@gloom-sh/terminal`'s
    preinstall returns the help line "Install Bun (curl -fsSL https://bun.sh/install | bash)"
    and never fetches anything (v3). Since v6 also through one local variable whose every
    reference is shown or kept as data (`lang.javascript.shown_or_kept`): `praana@0.20.0`
    keeps its installer line in a `const` and returns it in a notice."""
    language = language_for(path)
    mapped = language is not None and data is not None and len(text.encode("utf-8")) == len(data)
    for match in NETWORK_TEXT.finditer(text):
        if not mapped or data is None or language is None:
            return True
        if not COMMAND_WORD.fullmatch(match.group(0)):
            return True
        if not shown_or_kept(data, language, len(text[: match.start()].encode("utf-8"))):
            return True
    return False


# The downloader shape (`downloader`): JavaScript install code that reaches the network, writes
# a stream to a file and unpacks it or makes it executable, with its URL built at run time or
# read from data (`msedgedriver`'s host root, `onpod.ai/cli`, `@byteplus/arkcli-probe-*`'s
# bootstrap). A fallback that fetches a platform package from the registry (esbuild's
# installer: it names the registry) is not one.
SINK: Final = re.compile(r"\bcreateWriteStream\s*\(|\bpipeline\s*\(|\.pipe\s*\(")
UNPACK: Final = re.compile(
    r"\bextract\w*\s*\(|\bunzip|\btar\b|AdmZip|\bdecompress\w*\s*\(|\bchmod(?:Sync)?\s*\(",
    re.IGNORECASE,
)
REGISTRY_FALLBACK: Final = re.compile(
    r"registry\.npmjs\.org|npm_config_registry|registry\.npmmirror\.com", re.IGNORECASE
)


def _downloader(texts: Mapping[str, str], install_files: Mapping[str, bytes]) -> list[Found]:
    code = {p: t for p, t in texts.items() if language_for(p) is not None and p in install_files}
    joined = "\n".join(code.values())
    if not UNPACK.search(joined) or REGISTRY_FALLBACK.search(joined):
        return []
    for path, text in code.items():
        if match := SINK.search(text):
            return [("downloader", path, *_where(text, match.start(), match.end()), "")]
    return []


def exe_runs(word: str, shipped: frozenset[str] | None, texts: Mapping[str, str]) -> bool:
    """Whether an `[exe]` match (`EXE_COMMAND`'s text) runs a shipped or downloaded program
    (v8): `msiexec /i` and `Start-Process` always count, so does a name with a directory part
    (`./setup.exe`, `bin\\x.exe`, `%TEMP%\\x.exe`). A bare name (`codex.exe`, looked up on
    PATH) counts only when the package ships a file of that name or the install code downloads
    to one (in a URL path, after `-o`/`--output`/`-OutFile`, in a `createWriteStream` call).
    Unknown `shipped` (None) counts every name, as v7 did."""
    word = word.strip().lstrip("\"'`&|;($ \t").strip()
    if shipped is None or not _EXE_NAME.fullmatch(word) or re.search(r"[/\\]", word):
        return True
    bare = word.lower()
    if any(p.rsplit("/", 1)[-1].lower() == bare for p in shipped):
        return True
    named = re.escape(bare)
    downloaded = re.compile(
        rf"/{named}\b|(?:-o|-O|--output|-OutFile)\s+[\"']?[^\s\"']*?{named}\b"
        rf"|createWriteStream\([^)]{{0,200}}{named}",
        re.IGNORECASE,
    )
    return any(downloaded.search(t) for t in texts.values())


def _npx_at_load(line: int, package: str, at_load: Sequence[tuple[int, str]]) -> bool:
    """Whether an `npx` match at `line` is one of the commands that run when its file is loaded
    (`lang.at_load.commands`): the call starts on that line or up to 3 lines before it, or its
    text runs the same package with a registry runner."""
    runner = re.compile(_NPX + r"\b[^\n]*\b" + re.escape(package) + r"\b", re.IGNORECASE)
    return any(0 <= line - start <= 3 or runner.search(text) for start, text in at_load)


def _once[T](test: Callable[[], T]) -> Callable[[], T]:
    """`test`, run at most once (`called_exports` parses the install files)."""
    result: list[T] = []

    def once() -> T:
        if not result:
            result.append(test())
        return result[0]

    return once


MAX_EXPORT_TARGETS: Final = 64  # targets read from a manifest's `exports` for one subpath


class _Own:
    """The package's own name and main file (review round 2 of the fix loop): during its own
    install `require("kx/bin/x.js")` loads the package's `bin/x.js` (`node_modules/kx`), and
    `require("kx")` its `main`. Review round 3: through the manifest's `exports` first, as
    Node resolves a load by the package's own name (`"./spaces": "./bin/spaces.js"`, a
    string, conditions, `./*` patterns): every condition's target counts."""

    def __init__(self, manifest: Mapping[str, object], name: str) -> None:
        main = manifest.get("main")
        self.name = name
        self.main = main if isinstance(main, str) and main else "index.js"
        self.exports = manifest.get("exports")

    def targets(
        self, importer: str, specifier: str, files: Mapping[str, bytes]
    ) -> frozenset[str] | None:
        """The package files a load's specifier may name (`resolve` for a relative one), or
        None when the manifest's `exports` can't be read for it."""
        if specifier.startswith("."):
            found = resolve(importer, specifier, files)
            return frozenset({found}) if found is not None else frozenset()
        if not self.name or not (specifier == self.name or specifier.startswith(self.name + "/")):
            return frozenset()
        rest = specifier[len(self.name) :].lstrip("/")
        out: set[str] = set()
        if self.exports is not None:
            mapped = _export_targets(self.exports, "./" + rest if rest else ".")
            if mapped is None:
                return None
            out |= {f for t in mapped if (f := resolve("package.json", t, files)) is not None}
        direct = resolve("package.json", "./" + (rest or self.main), files)
        return frozenset(out | ({direct} if direct is not None else set()))

    def loads(self, importer: str, specifier: str, files: Mapping[str, bytes], path: str) -> bool:
        """Whether the specifier may load `path` (any file when `exports` can't be read)."""
        found = self.targets(importer, specifier, files)
        return found is None or path in found


def _export_targets(exports: object, subpath: str) -> list[str] | None:
    """The targets a manifest's `exports` gives a subpath (`.`, `./spaces`): a string; a map
    of subpaths (with one `*` pattern each); conditions, all of them; arrays, all of them.
    None when it can't be read (another type, too many targets)."""
    if (
        isinstance(exports, dict)
        and exports
        and all(isinstance(k, str) and k.startswith(".") for k in exports)
    ):
        chosen: list[object] = []
        for key, value in exports.items():
            if key == subpath:
                chosen.append(value)
            elif key.count("*") == 1:
                head, tail = key.split("*")
                fits = len(subpath) >= len(head) + len(tail)
                if fits and subpath.startswith(head) and subpath.endswith(tail):
                    middle = subpath[len(head) : len(subpath) - len(tail)]
                    chosen.append(_substituted(value, middle))
        found: list[str] = []
        for value in chosen:
            leaves = _leaves(value)
            if leaves is None:
                return None
            found += leaves
        return found
    if subpath != ".":
        return [] if isinstance(exports, (str, dict, list)) else None
    return _leaves(exports)


def _substituted(value: object, middle: str) -> object:
    if isinstance(value, str):
        return value.replace("*", middle)
    if isinstance(value, list):
        return [_substituted(v, middle) for v in value[:MAX_EXPORT_TARGETS]]
    if isinstance(value, dict):
        return {k: _substituted(v, middle) for k, v in list(value.items())[:MAX_EXPORT_TARGETS]}
    return value


def _leaves(value: object) -> list[str] | None:
    """Every string target in a conditions object or array (`null` names none), at most
    `MAX_EXPORT_TARGETS`; None for anything else or more."""
    out: list[str] = []
    stack = [value]
    while stack:
        current = stack.pop()
        if current is None:
            continue
        if isinstance(current, str):
            out.append(current)
        elif isinstance(current, list):
            stack.extend(current)
        elif isinstance(current, dict):
            stack.extend(current.values())
        else:
            return None
        if len(out) + len(stack) > MAX_EXPORT_TARGETS:
            return None
    return out


def _called(
    path: str,
    install_files: Mapping[str, bytes],
    texts: Mapping[str, str],
    own: _Own | None = None,
) -> Callable[[int], bool]:
    """Whether install code may run the code at an offset of `texts[path]` by calling into
    the loaded file `path` (v12; v16, K-3: only the exports it calls, `called_exports`, and
    what they can reach, `lang.javascript.ExportReach`)."""
    exports = _once(lambda: called_exports(path, install_files, texts, own))
    reach = _once(lambda: _reach(path, install_files, texts, own))

    def at(offset: int) -> bool:
        called = exports()
        if called is None:
            return True
        if not called:
            return False
        found = reach()
        text = texts.get(path, "")
        return found is None or found.reached(len(text[:offset].encode("utf-8")), called)

    return at


def _reach(
    path: str,
    install_files: Mapping[str, bytes],
    texts: Mapping[str, str],
    own: _Own | None = None,
) -> ExportReach | None:
    """`path`'s `ExportReach`, None when offsets in its text are not its bytes', or when it
    loads itself (`import * as self from "./x.js"` reaches its exports by any name; review
    round 2: also by the package's own name, `require("kx/bin/x.js")`)."""
    data, text, language = install_files.get(path), texts.get(path), language_for(path)
    if data is None or text is None or language is None:
        return None
    if len(text.encode("utf-8")) != len(data):
        return None
    owner = own or _Own({}, "")
    if any(owner.loads(path, s, install_files, path) for s in load_specifiers(data, language)):
        return None
    found = ExportReach(data, language)
    if any(owner.loads(path, s, install_files, path) for s in found.held):
        return None  # review round 3: `const me = "./x.js"; require(me)`
    return found


def called_into(path: str, install_files: Mapping[str, bytes], texts: Mapping[str, str]) -> bool:
    """Whether install code may call into the loaded install file `path` at all (v12): any
    export, or one it can't tell (`called_exports`)."""
    return called_exports(path, install_files, texts) != frozenset()


def called_exports(
    path: str,
    install_files: Mapping[str, bytes],
    texts: Mapping[str, str],
    own: _Own | None = None,
) -> frozenset[str] | None:
    """The exports of the loaded install file `path` that other install files may call (v16,
    K-3; v12 asked only whether they call any): `require("./x").start()`, `x.start()` on a
    bound module, a destructured or imported `start` used again (`_called_names`). Empty:
    only loaded for its top-level code (`_only_loads`). None (any): a load by a path built at
    run time (`path.join`, a `+` of strings), a dynamic `import()`, a re-export, the module
    handed on (`module.exports = require(...)`, `f(require(...))`), indexed or iterated, a
    rest pattern, `default`. A file no JavaScript install file loads (one a script runs as a
    program, `node lib/x.js`) is not called into; what runs then is its top level. Review
    round 2 of the fix loop: a load by the package's own name (`own`: `require("kx/bin/x.js")`)
    counts as a relative one does."""
    owner = own or _Own({}, "")
    names: set[str] = set()
    for importer, data in sorted(install_files.items()):
        language = "javascript" if virtual_path(importer) else language_for(importer)
        if importer == path or language is None:
            continue
        specifiers = []
        for specifier in load_specifiers(data, language):
            targets = owner.targets(importer, specifier, install_files)
            if targets is None:
                return None  # review round 3: `exports` that can't be read
            if path in targets:
                specifiers.append(specifier)
        text = texts.get(importer) or data.decode("utf-8", "replace")
        for specifier in specifiers:
            found = _called_names(text, specifier)
            if found is None:
                return None
            names |= found
    return frozenset(names)


_ID: Final = r"[A-Za-z_$][\w$]*"
# A load for the file's top-level code only, as what precedes the specifier's string: a
# `require(` or `import` statement (`require("./x");`, `import "./x";`), or a name bound to
# the module (`const x = require(`, `const { a, b: c } = require(`, `import x from`,
# `import * as x from`, `import { a, b as c } from`, `import x, { a } from`).
_BARE_REQUIRE: Final = re.compile(r"(?:\A|[;{}])\s*require\s*\(\s*\Z")
_BARE_IMPORT: Final = re.compile(r"(?:\A|[;{}]|\n)[ \t]*import\s*\Z")
_BOUND_REQUIRE: Final = re.compile(
    r"(?<![\w$.])(?:const|let|var)\s+(" + _ID + r"|\{[^{}]*\})\s*=\s*require\s*\(\s*\Z"
)
_BOUND_IMPORT: Final = re.compile(
    r"(?:\A|[;{}]|\n)[ \t]*import\s+(?!type\b)((?:" + _ID + r"\s*,\s*)?(?:\*\s*as\s+"
    + _ID + r"|\{[^{}]*\})|" + _ID + r")\s+from\s*\Z"
)  # fmt: skip
# After a `require("./x"` that is a statement: its `)`, then the statement's end.
_REQUIRE_END: Final = re.compile(r"\A\s*\)[ \t]*(?:;|\}|\Z|\n(?=\s*(?:[}]|(?!in\b)" + _ID + r")))")
# After a `require("./x"` bound to a name: its `)`, not called, read or tagged.
_BOUND_END: Final = re.compile(r"\A\s*\)(?!\s*(?:[.(\[`]|\?\.))")
# After a `require("./x"`: its `)` and one of its exports read (v16).
_REQUIRE_MEMBER: Final = re.compile(r"\A\s*\)\s*\??\.\s*(" + _ID + r")")
# After a use of a bound module: one of its exports read (v16).
_MEMBER: Final = re.compile(r"\s*\??\.\s*(" + _ID + r")")  # `match(text, pos)`: no `\A`
_LOOKBACK: Final = 400


def _only_loads(text: str, specifier: str) -> bool:
    """Whether every place `text` names `specifier` (as a quoted string) loads it only for its
    top-level code: a bare `require`/`import` statement, or names bound to the module that
    `text` never uses again (`_BOUND_REQUIRE`, `_BOUND_IMPORT`). No such place (the path built
    at run time) is not only loading (v12)."""
    return _called_names(text, specifier) == frozenset()


def _called_names(text: str, specifier: str) -> frozenset[str] | None:
    """The exports of the module `specifier` names that `text` may call (v16, K-3): empty when
    every place only loads it (`_only_loads`); the name `x` of `require("./m").x`, of
    `m.x` for a bound `m` (every use of `m` must read a plain name), or of a destructured or
    imported `x` (`{ x }`, `{ x: y }`, `{ x as y }`) whose local name is used again. None
    (any export): no place names it as a quoted string (built at run time), the module
    handed on, called, indexed or tagged, a binding not read here (a nested or rest pattern),
    and `default` (CommonJS interop: the whole module)."""
    places = list(re.finditer(r"([\"'`])" + re.escape(specifier) + r"\1", text))
    if not places:
        return None
    names: set[str] = set()
    for place in places:
        start = max(0, place.start() - _LOOKBACK)
        # `\A` is the file's start: a window cut from inside the file starts with a stop.
        before = ("\0" if start else "") + text[start : place.start()]
        after = text[place.end() : place.end() + _LOOKBACK]
        if _BARE_IMPORT.search(before):
            continue
        bare = _BARE_REQUIRE.search(before)
        if bare and _REQUIRE_END.match(after):
            continue
        bound = _BOUND_REQUIRE.search(before)
        if (bare or bound) and (member := _REQUIRE_MEMBER.match(after)):
            names.add(member.group(1))  # `require("./x").start(...)`: the result is bound
            continue
        if bound is not None and not _BOUND_END.match(after):
            return None
        bound = bound or _BOUND_IMPORT.search(before)
        pairs = _bound_pairs(bound.group(1)) if bound is not None else None
        if bound is None or not pairs:
            return None
        declared_at = place.start() - (len(before) - bound.start())
        rest = text[:declared_at] + " " * (place.end() - declared_at) + text[place.end() :]
        for key, local in pairs:
            uses = list(re.finditer(r"(?<![\w$./])" + re.escape(local) + r"(?![\w$])", rest))
            if key is not None:
                if uses:
                    names.add(key)
                continue
            for use in uses:
                member = _MEMBER.match(rest, use.end())
                if member is None:
                    return None  # the module itself handed on, called or indexed
                names.add(member.group(1))
    return None if "default" in names else frozenset(names)


def _bound_pairs(binding: str) -> list[tuple[str | None, str]] | None:
    """What a `require` or `import` binding gives, as (export, local name): `(None, x)` for
    the whole module (`x`, `* as x`), `("a", "b")` for `{ a: b }` / `{ a as b }`, and
    `{ a = 1 }` too; None when one can't be read (a nested or rest pattern, a computed key)."""
    out: list[tuple[str | None, str]] = []
    head, _, braced = binding.partition("{")
    for part in head.split(","):
        part = re.sub(r"^\s*\*\s*as\s+", "", part).strip()
        if not part:
            continue
        if not re.fullmatch(_ID, part):
            return None
        out.append((None, part))
    if braced:
        inner, _, tail = braced.partition("}")
        if tail.strip():
            return None
        for part in inner.split(","):
            part = re.sub(r"^\s*type\s+", "", part.split("=")[0]).strip()
            if not part:
                continue
            match = re.fullmatch(r"(" + _ID + r")(?:\s*(?::|\s+as\s+)\s*(" + _ID + r"))?", part)
            if match is None:
                return None  # `...rest`, a nested pattern, a string key
            out.append((match.group(1), match.group(2) or match.group(1)))
    return out


def _text_downloads(
    path: str,
    text: str,
    data: bytes | None,
    manifest: Mapping[str, Any],
    name: str,
    network: bool,
    *,
    at_load: Sequence[tuple[int, str]] | None = None,
    exe: Callable[[str], bool] = lambda _: True,
    called: Callable[[int], bool] = lambda _: True,
) -> list[Found]:
    runs = _runs(path, data, text)
    found: list[Found] = []

    def add(form: str, match: re.Match[str], key: str = "") -> None:
        found.append((form, path, *_where(text, match.start(), match.end()), key))

    shell = path.lower().endswith(SHELL_SUFFIXES)
    for match in FETCH_COMMAND.finditer(text):
        group = 1 if match.group(1) else 2
        source = download_source(match.group(group), manifest, name)
        if shell and fetched_as_data(text, match.start(group)):
            continue  # v5: a response captured into a variable, only ever data
        if source is not None and runs(match.start(group)):
            add("fetch" if source == "third-party" else "own", match)
    for match in FETCH_ARGV.finditer(text):
        source = download_source(match.group(1), manifest, name)
        if source is not None and runs(match.start()):
            add("fetch" if source == "third-party" else "own", match)
    for match in EXE_COMMAND.finditer(text):
        if (language_for(path) is None or runs(match.start())) and exe(match.group(0)):
            add("exe", match)
    if language_for(path) is not None:
        for match in EXE_VARIABLE.finditer(text):
            if _runner_given(text, match.group(1)):
                add("exe", match)
    for match in BROWSER_ARGV.finditer(text):
        if runs(match.start()):
            add("tool", match, "playwright")  # Playwright's CLI run by path
    for match in PREBUILT.finditer(text):
        if runs(match.end() - 1):
            add("prebuilt", match)
    constants = string_constants(text) if language_for(path) is not None else {}
    for argv, matches in ((False, TOOL.finditer(text)), (True, TOOL_ARGV.finditer(text))):
        for match in matches:
            if runs(match.end() - 1):
                word = tool_word(match.group(0))
                fetched = tool_command(text, match, word, argv=argv, constants=constants)
                add("tool", match, f"{word} {fetched}".strip())
    for match in (*NPX.finditer(text), *NPX_ARGV.finditer(text)):
        package = match.group(1)
        if not _foreign_package(package, manifest, name) or not runs(match.start(1)):
            continue
        if (
            at_load is not None
            and not _npx_at_load(text.count("\n", 0, match.start()) + 1, package, at_load)
            and not called(match.start(1))
        ):
            continue  # v8: only loaded, not run at load; v12/v16: and not reached by a call
        form = "guard" if package.lower().split("@")[0] in GUARDS else "npx"
        if form == "npx" or GUARDS_COUNT:
            add(form, match)
    for match in (*NPM_INSTALL.finditer(text), *NPM_INSTALL_ARGV.finditer(text)):
        foreign = any(_foreign_package(n, manifest, name) for n in _npm_names(match.group(1)))
        if foreign and runs(match.start(1)):
            add("npm", match)
    if network or path.lower().endswith(SCRIPT_SUFFIXES):
        for match in URL.finditer(url_text(path, text)):
            url = match.group(0).rstrip(".,;")
            if DOWNLOAD_URL.search(url):
                source = download_source(url, manifest, name)
                if source is not None:
                    add("fetch" if source == "third-party" else "own", match)
    return found


def url_text(path: str, text: str) -> str:
    """`text` as the URL form reads it, offsets kept: `#` comments blanked (`_hash_comments`)
    and each template expression one placeholder (`_EXPRESSION`)."""
    plain = list(text)
    for start, end in _hash_comments(path, text):
        plain[start:end] = " " * (end - start)
    return _EXPRESSION.sub(lambda m: "${" + "x" * (len(m.group(0)) - 3) + "}", "".join(plain))


def _hash_comments(path: str, text: str) -> list[tuple[int, int]]:
    """The (start, end) offsets of the `#` comments of an install text (`HASH_COMMENT`).

    In JavaScript only a line of a document kept in a multi-line string or template (a YAML or
    TOML file the code writes) has `#` comments: the `#` must have no quote before it on its
    line, so the string it is in opened on an earlier line; it ends at the line's end or the
    first quote (v10). JavaScript source never has one: comments are blanked already
    (`code_text`), and a `#` after a quote on its line is in a one-line string (v12: v8 and
    v10 blanked `get(" # https://...".slice(3))` and, before v10, the rest of a minified line
    after `' # '`). In a shell, PowerShell or batch script and a hook command line a `#` comment
    runs to the line's end, but not from a `#` inside quotes (`X=" # "; ...`, v12), also a
    string opened on an earlier line (v13, `lang.shell.in_string`: `X="a` then `# " ; curl
    ...`). v13 blanks a `#` only when both the line's own quotes and the whole script's say it
    is outside a string, so it blanks no more than v12."""
    javascript = language_for(path) is not None
    inside = None if javascript else in_string(text, path)
    spans: list[tuple[int, int]] = []
    for match in HASH_COMMENT.finditer(text):
        start = match.start()
        if spans and start < spans[-1][1]:
            continue  # inside the comment before it
        before = text[text.rfind("\n", 0, start) + 1 : start]
        if javascript:
            if _QUOTE.search(before):
                continue
            end = _JS_COMMENT_END.search(text, match.end())
            spans.append((start, end.start() if end else len(text)))
        elif not _in_shell_quotes(before) and not (inside is not None and inside(start)):
            newline = text.find("\n", start)
            spans.append((start, newline if newline >= 0 else len(text)))
    return spans


def _in_shell_quotes(line: str) -> bool:
    """Whether the end of `line` (a shell line's text before a `#`) is inside a quoted string:
    `'...'` has no escapes, `"..."` and unquoted text have `\\`."""
    quote = ""
    escaped = False
    for char in line:
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote:
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
    return bool(quote)


# Hosts that serve anyone's files: whose files a URL on them names is its first path segment
# (v13). GitHub's own (`github_owner`) are read by `_GITHUB_OWNER`.
_SHARED_HOSTS: Final = frozenset({"gitlab.com", "bitbucket.org", "codeberg.org"})


def download_key(url: str) -> str:
    """Whose download a URL names, to compare across releases (v13): its host, and on a host
    that serves anyone's files the account it points into (`github.com/kxorg`,
    `raw.githubusercontent.com/kxorg`, `gitlab.com/kxorg`; an account built at run time is
    `host/$`). v11 compared the host alone, so a `--download` URL or a mirror moved from
    `github.com/kxorg/...` to `github.com/evil/...` continued."""
    host = _host(url)
    owner = github_owner(url)
    if owner is None and host in _SHARED_HOSTS:
        owner = url.split("/")[3].lower() if url.count("/") >= 3 else None
    if not owner:
        return host
    return f"{host}/{'$' if '$' in owner else owner}"


def download_hosts(texts: Mapping[str, str], manifest: Mapping[str, Any], name: str) -> set[str]:
    """Whose downloads (`download_key`: the host, and on a host that serves anyone's files the
    account) the URLs the install texts (`install_texts`) name, as the URL form reads them
    (`url_text`), that could be a download (`download_source` is not None: not the registry,
    a page link or a host built at run time), any path (v11). A mirror, a `--download` URL or
    a tool's download host set in the install code is one; a URL in a message or a comment is
    not (blanked)."""
    return {
        download_key(url)
        for path, text in texts.items()
        for match in URL.finditer(url_text(path, text))
        if download_source(url := match.group(0).rstrip(".,;"), manifest, name) is not None
    }


def _runner_given(text: str, name: str) -> bool:
    """Whether a runner call (`exec*`, `spawn*`, `execa*`, `run*`) takes the variable `name`
    as its first argument."""
    pattern = r"(?<![\w$.])(?:exec\w*|spawn\w*|execa\w*|run\w*)\s*\(\s*" + re.escape(name)
    return re.search(pattern + r"(?![\w$])", text) is not None


def _runs(path: str, data: bytes | None, text: str) -> Callable[[int], bool]:
    """A test of whether the command string at an offset of `text` runs: in JavaScript, when
    it is handed to a runner (`lang.javascript.handed_to_runner`: as an argument, an argument
    list, or a variable a runner is given), not when it is shown, kept as data or written into
    a file; in a hook command line or a script, always (messages are blanked)."""
    language = language_for(path)
    mapped = language is not None and data is not None and len(text.encode("utf-8")) == len(data)
    ascii_text = text.isascii()  # a character offset is the byte offset

    def runs(offset: int) -> bool:
        if not mapped or data is None or language is None:
            return True
        at = offset if ascii_text else len(text[:offset].encode("utf-8"))
        return handed_to_runner(data, language, at)

    return runs


# The tool a `tool` match runs, by its word (v9): the first tool name in the match, aliases
# joined (`@playwright/test`, `playwright-core` -> `playwright`; `pip3`, `python -m pip` ->
# `pip`; `browsers`, `@puppeteer/browsers` -> `puppeteer`).
_TOOL_WORD: Final = re.compile(
    r"(?<![\w.-])(@playwright/test|playwright(?:-core|-chromium)?|patchright"
    r"|@puppeteer/browsers|puppeteer|browsers|camoufox(?:-js)?|pipx|pip[\d.]*|uv|cargo|go|gem"
    r"|skills|huggingface-cli|hf|webdriver-manager)(?![\w-])",
    re.IGNORECASE,
)
_TOOL_ALIASES: Final = {
    "@playwright/test": "playwright",
    "playwright-core": "playwright",
    "playwright-chromium": "playwright",
    "@puppeteer/browsers": "puppeteer",
    "browsers": "puppeteer",
    "camoufox-js": "camoufox",
    "hf": "huggingface-cli",
}


# Where a tool's command ends: a command line's end, a string's, a shell separator; an
# argument list's at its `]` or the call's `)`.
_COMMAND_END: Final = re.compile(r"[\n\"'`;|&)]|\$\(")
_ARGV_END: Final = re.compile(r"[\])\n]")
_COMMAND_CHARS: Final = 300


# Tools whose arguments name what they fetch from a third party (a package, a module path, a
# git URL, a skill or model repository). The browser tools' arguments only pick browsers from
# their vendor's own host: their word is enough.
_PACKAGE_TOOLS: Final = frozenset(
    {"pip", "pipx", "uv", "cargo", "go", "gem", "skills", "huggingface-cli"}
)


# A JavaScript constant string: `const PKG = "kx-cli"` (v11, `string_constants`).
_STRING_CONSTANT: Final = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(["'`])([^"'`\n\\$]{0,200})\2"""
)
# What follows a command string that ends at its quote: `+ PKG`, `+ " --user"` (v11).
_CONCATENATED: Final = re.compile(
    r"""(?:\s*\+\s*(?:[A-Za-z_$][\w$.]*|"[^"\n]*"|'[^'\n]*'|`[^`\n]*`))+"""
)
# In a tool's arguments: a string literal (kept), a template expression, or an identifier.
_ARGUMENT: Final = re.compile(
    r""""[^"\n]*"|'[^'\n]*'|\$\{\s*(?P<expr>[^{}]*?)\s*\}"""
    r"""|(?<![\w$.@/-])(?P<ident>[A-Za-z_$][\w$]*)(?![\w$@/-])"""
)


def string_constants(text: str) -> dict[str, str]:
    """The JavaScript names given one constant string in `text` (`_STRING_CONSTANT`), name ->
    value; a name given two different values reads as both, joined by `|` (v11)."""
    values: dict[str, set[str]] = {}
    for match in _STRING_CONSTANT.finditer(text):
        values.setdefault(match.group(1), set()).add(match.group(3))
    return {name: "|".join(sorted(found)) for name, found in values.items()}


def _resolved(code: str, constants: Mapping[str, str], *, bare: bool) -> str:
    """`code` with each `${name}`, and when `bare` each identifier outside a string (an
    argument list's or a concatenation's), replaced by the constant string it holds; an
    expression that holds none stays `${...}`."""

    def value(match: re.Match[str]) -> str:
        if (expr := match.group("expr")) is not None:
            return constants.get(expr, match.group(0))
        if (ident := match.group("ident")) is not None and bare:
            return constants.get(ident, ident)
        return match.group(0)

    return _ARGUMENT.sub(value, code)


def tool_command(
    text: str,
    match: re.Match[str],
    word: str,
    *,
    argv: bool,
    constants: Mapping[str, str] | None = None,
) -> str:
    """What a `tool` match fetches (v10): for a package tool (`_PACKAGE_TOOLS`), its arguments
    after the match to the end of the command (`_COMMAND_END`; an argument list's `]`),
    normalised so a release that only bumps a version fetches the same: quotes, brackets and
    commas dropped, `${...}` and dotted version numbers masked, spaces joined, lower-cased;
    for any other tool, nothing. `pip install kx-cli` and `pip install evil-stealer` differ;
    so do `go install github.com/a/kx@latest` and `.../b/kx@latest`.

    v11, `constants` (JavaScript's `string_constants`): a command string that ends at its
    quote takes what is concatenated to it (`"pip install " + PKG`), and a name in the
    arguments (`${PKG}`, an argument list's `PKG`, a concatenated `PKG`) is read as the
    constant it holds, so `const PKG = "evil-stealer"` is not `const PKG = "kx-cli"`. A value
    built at run time stays a placeholder."""
    if word not in _PACKAGE_TOOLS:
        return ""
    constants = constants or {}
    tail = text[match.end() : match.end() + _COMMAND_CHARS]
    end = (_ARGV_END if argv else _COMMAND_END).search(tail)
    command = _resolved(tail[: end.start()] if end else tail, constants, bare=argv)
    quoted = not argv and end is not None and end.group(0) in "\"'`"
    if quoted and end is not None and (joined := _CONCATENATED.match(tail, end.end())):
        pieces = re.sub(r"\s*\+\s*", " ", joined.group(0))
        command += " " + _resolved(pieces, constants, bare=True)
    command = re.sub(r"\$\{[^}]*\}", "${}", command)
    command = re.sub(r"\d+(?:\.\d+)+", "N", command)
    command = re.sub(r"[\"'`\[\],]", " ", command)
    return " ".join(command.lower().split())


def tool_word(text: str) -> str:
    """The tool a `TOOL` or `TOOL_ARGV` match runs (`playwright`, `pip`, `cargo`, ...), its
    aliases joined; the whole match, lower-cased and spaces joined, when no word is found."""
    match = _TOOL_WORD.search(text)
    if match is None:
        return " ".join(text.lower().split())
    word = match.group(1).lower()
    if re.fullmatch(r"pip[\d.]*", word):
        return "pip"
    return _TOOL_ALIASES.get(word, word)


# Forms that a release may keep from its previous release at LOW (v9, option P): downloads of
# the package's own files, its native prebuilt, a named tool, a package-manager guard. Never
# `fetch` (a third-party host), `downloader` (a host built at run time), `npx`, `npm` or `exe`.
CONTINUED_FORMS: Final = frozenset({"own", "prebuilt", "tool", "guard"})
CONTINUED_WEIGHT: Final = 1.0


def repository_url(manifest: Mapping[str, Any]) -> str | None:
    """The `repository` the manifest declares, as one string to compare: `github:owner/name`
    for a GitHub repository however it is written (`git+https://...git`, `git@github.com:`,
    `owner/name` shorthand), otherwise the URL lower-cased without `git+`, its scheme, `.git`
    and a trailing slash."""
    repository = manifest.get("repository")
    url = repository.get("url") if isinstance(repository, dict) else repository
    if not isinstance(url, str) or not url.strip():
        return None
    if (repo := own_repo(manifest)) is not None:
        return f"github:{repo[0]}/{repo[1]}"
    text = url.strip().lower()
    if re.fullmatch(r"(?:github:)?[\w.-]+/[\w.-]+", text):
        owner, name = text.removeprefix("github:").split("/")
        return f"github:{owner}/{name.removesuffix('.git')}"
    text = re.sub(r"^git\+", "", text)
    text = re.sub(r"^[a-z+]+://(?:[^@/]+@)?", "", text)
    return text.removesuffix("/").removesuffix(".git")


def identity(manifest: Mapping[str, Any]) -> tuple[str | None, str | None, frozenset[str]]:
    """What makes a download `own` (`download_source`) that a release can change: its declared
    repository (`repository_url`), its homepage's host, and the author's and maintainers'
    names (an author's GitHub account is `own`). The scope or name can't change between
    releases."""
    return repository_url(manifest), _home_host(manifest), frozenset(_author_names(manifest))


def prebuilt_source(manifest: Mapping[str, Any]) -> tuple[str | None, str, str]:
    """Where a native prebuilt comes from (v10): `prebuild-install` builds its URL from the
    declared `repository` (or `binary.host`), `node-pre-gyp` from `binary` (`host`,
    `remote_path`, `package_name`); v11 also `config`, which `prebuild-install` reads too
    (the fields `funnel._TOOL_FIELDS` hashes), each with the strings that follow the release
    masked (`util.volatile`), as the install fingerprint compares them. v16 (fix loop F8,
    U9-10): the repository without its commit-ish (`#v1.0.1`, `#main`), which names no
    download source: `prebuild-install` builds its URL from the owner and name, and a
    non-GitHub repository pinned to the release's tag broke continuity. The rest of the URL
    is compared as it is (masking it would read an owner whose name looks like a hash as
    any other)."""

    def field(key: str) -> str:
        return masked(json.dumps(manifest.get(key), sort_keys=True, default=str))

    repository = repository_url(manifest)
    if repository is not None:
        repository = repository.split("#", 1)[0]
    return repository, field("binary"), field("config")


def continued(change: CodeChange, found: Sequence[Found]) -> bool:
    """Whether `found` (the version's downloads) only continues what its previous release's
    install code already did (v9, option P): every form is one of `CONTINUED_FORMS`; the
    version has a base (`install_files_before` and `manifest_before`); `downloads()` on the
    base's install files, manifest and install profile finds every one of the forms; for
    `own`, the identity (`identity`) is the base's; for `tool`, every tool word and what a
    package tool fetches (`tool_command`, v11 with constants read as their values) was the
    base's too; for `prebuilt`, where the prebuilt comes from (`prebuilt_source`) is the
    base's; and (v11) every download host the install code names (`download_hosts`) is one
    the base's install code named (v13: on a host that serves anyone's files, the same
    account, `download_key`). Anything else (a new package, no base, another form, a changed
    identity, another package or prebuilt host, a new mirror or download host or account) is
    not."""
    forms = {f[0] for f in found}
    before = change.install_files_before
    manifest = change.manifest_before
    if not forms or not forms <= CONTINUED_FORMS or before is None or manifest is None:
        return False
    if "own" in forms and identity(change.snapshot.manifest) != identity(manifest):
        return False
    if "prebuilt" in forms and prebuilt_source(change.snapshot.manifest) != prebuilt_source(
        manifest
    ):
        return False
    name = change.snapshot.ref.name
    install = change.install_before
    base = downloads(
        before,
        manifest,
        name,
        install is not None and Capability.NETWORK in install.capabilities,
        at_load=_commands(install),
    )
    if not forms <= {f[0] for f in base}:
        return False
    tools = {f[4] for f in found if f[0] == "tool"}
    if not tools <= {f[4] for f in base if f[0] == "tool"}:
        return False
    hosts = download_hosts(
        install_texts(change.install_files, change.snapshot.manifest),
        change.snapshot.manifest,
        name,
    )
    return hosts <= download_hosts(install_texts(before, manifest), manifest, name)


class InstallDownload(BaseRule):
    """Install code that changed (or is new) downloads files, scripts or binaries from outside
    the npm registry (module docstring). Added 2026-11-10 (round 6,
    `docs/proposals/precision-round6-R.md`). v2 (2026-11-11, recall round 8 R): the `tool` form
    takes `webdriver-manager update`.

    v3 (2026-11-12, `docs/proposals/precision-round8-P.md` P2): in JavaScript, a `curl`,
    `wget` or PowerShell word in a string that is only shown or kept as data
    (`lang.javascript.shown_not_run`) no longer makes the install code "reach the network"
    (`_network_text`), so the URLs it keeps are no download. `@gloom-sh/terminal@0.20.8` and
    `gloomberb@0.20.8` returned a help line naming Bun's and Gloom's `curl`/`irm` installers
    and were reported for it; their preinstall only rewrites a shebang.

    v4 (2026-11-12, `docs/proposals/precision-round9-Q.md` Q2): the code a hook passes inline
    to `node -e` is read once, as JavaScript (`package.json#scripts.<hook>.js`), and blanked in
    the hook line (`install.inline_blanked`). `@lark-codem/codem-core-win32-*`'s postinstall
    only `chmod`s its shipped `codem-core.exe`; read as a hook line, the quoted file name looked
    like an executable the line starts.

    v5 (2026-11-12, round 9 Q1): in a shell script, a constant `curl`/`wget` captured into a
    variable whose text is only ever data (`lang.shell.fetched_as_data`: kept, compared, or sent
    as a request's data or header; never run, saved, piped or handed to a function) is no
    download. `@lightdash/cli`'s `track.sh` fetches a random UUID from `uuidgenerator.net` and
    POSTs an install event with it to its analytics host. A download URL in the same command
    (`DOWNLOAD_URL`) still counts through the URL form.

    v6 (2026-11-12, round 9 Q3): v3's test follows one local variable
    (`lang.javascript.shown_or_kept`). `praana@0.20.0`'s postinstall builds `const installer =
    win ? \\`irm ${INSTALL_PS1_URL} | iex\\` : \\`curl -fsSL ${INSTALL_SH_URL} | sh\\`` and only
    returns it in the lines of a notice; v3 stopped at the assignment, so the `curl` word made
    the code "reach the network" and the raw installer URLs it exports read as downloads. A
    variable a runner is given, that is exported, or handed on further still counts.

    v7 (2026-12-19, step 4 W11, decision 0035): only new or changed install code. No finding
    when `CodeChange.install_unchanged is True` (W10's `funnel.install_fingerprint`: install
    files, hook commands, `binding.gyp` commands and registry hooks all the previous
    release's). v1-v6 reported every version whose install code downloads, changed or not
    (`ONLY_WHEN_CHANGED` off, and when on it compared the install files only, so a changed
    hook command with the same files read as unchanged). The text no longer cites the
    retired "unwanted" ruling (decision 0031).

    v8 (2026-12-19, step 4 W13d): three narrowings from the live false positives, each with a
    malicious twin that still fires. (1) The URL form skips `#` comments (`HASH_COMMENT`: YAML,
    TOML, shell) and GitHub release *pages* (`/releases/tag/`, HTML, not an asset):
    `@phnx-labs/agents-cli` keeps a YAML template whose `# yaml-language-server: $schema=` URL
    is raw.githubusercontent.com; `lean-ctx-bin` and `phantom-secrets` keep a release page URL
    for their messages. (2) `[exe]` only for a shipped or downloaded program (`_exe_counts`):
    `openyida` spawns `codex.exe`, another product's CLI found on PATH. (3) `[npx]` in a file the
    install code only loads counts only when it runs at load (`Profile.commands`,
    `lang.at_load`): `@jlongo78/agent-spaces`'s postinstall loads `bin/spaces.js`, whose
    `npx next start` runs only in the CLI's `start` command. Known limit (closed by v12): a
    function of a loaded file that the hook's file calls was not followed across files.

    v9 (2026-12-19, step 4 W15, option P): form continuity. On an update with a base, a
    finding whose forms are only `own`, `prebuilt`, `tool` or `guard` is LOW, weight 1, when
    the previous release's install code already had every one of them (`continued`: the same
    `downloads()` on `install_files_before` and `manifest_before`), with the same identity for
    `own` (repository, homepage host, author names) and the same tool words for `tool`. The
    install code changed, but not how or from whose host it downloads: `@ekravo/cli`,
    `@newtjs/newt` and other own-release downloaders were reported on every changed release.
    `fetch`, `downloader`, `npx`, `npm`, `exe`, a new package and a changed identity stay
    MEDIUM.
    v10 (step 4 review fixes): (1) continuity compares what a `tool` installs, not only the
    tool's word (`tool_command`: `pip install kx-cli` -> `pip install evil-stealer`, or `go
    install` of another owner's module, was LOW), and where a `prebuilt` comes from
    (`prebuilt_source`: `repository` and `binary`, so `binary.host` moved to another host is
    MEDIUM); (2) in JavaScript a `#` comment ends at the first quote (`JS_HASH_COMMENT`, since
    v12 `_hash_comments`): a
    `' # '` string before a URL on a minified line hid the download;
    (3) install code reads as unchanged only with the package.json fields and shipped data
    files it reads unchanged too (`funnel.install_fingerprint` v2): a release that only moves
    `artifactDownloadUrls` or `binary.host` to another host changed its install code.

    v11 (2026-12-23, ultrareview of #7): (1) continuity reads a package tool's argument that is
    a JavaScript constant as its value (`tool_command`'s `constants`: `"pip install " + PKG`,
    `${PKG}`, `["install", PKG]`; v10 compared the name `PKG`), compares a prebuilt's `config`
    too (`prebuilt_source`), and needs every download host the install code names to be one
    its previous release's named (`download_hosts`): a mirror (`--kx_binary_host_mirror=`), a
    `--download` URL or `PLAYWRIGHT_DOWNLOAD_HOST` pointed elsewhere kept the form and was
    LOW; (2) "unchanged" is `funnel.install_fingerprint` v3: it also covers what this rule
    reads without the install code naming it (`artifactDownloadUrls`, which of the packages
    `npx` runs are declared dependencies, a shipped program's name in another case), so a
    release that drops the dependency its unchanged `npx` hook runs is read.

    v12 (2026-12-23, ultrareview of #7, findings 4 and 5): (1) a `#` comment is blanked only
    where it is one (`_hash_comments`). In JavaScript, only on a line of a document kept in a
    multi-line string or template (no quote before the `#` on its line): v10 still blanked
    `get(" # https://...".slice(3))`, a URL in the same one-line string as a `#`. In a script
    or hook command line, not from a `#` inside quotes (`X=" # "; ... https://...`).
    `@phnx-labs/agents-cli`'s YAML template comment stays blanked. (2) An `npx` in a file the
    install code only loads also counts when install code may call into that file
    (`called_into`): `require("./spaces.js").start()`, a bound or destructured name used
    again, an `import` whose names are used, a re-export, a path built at run time. v8 dropped
    an exported helper the hook's file calls (its "known limit"). `@jlongo78/agent-spaces`,
    whose postinstall binds `bin/spaces.js` and never uses it, stays dropped.

    v13 (2026-12-23, re-review of the ultrareview of #7, findings 2 and 4): (1) continuity
    compares whose download a URL names, not only its host (`download_key`): on GitHub's hosts,
    GitLab, Bitbucket and Codeberg the account too, so a `--download` URL, a mirror or
    `PLAYWRIGHT_DOWNLOAD_HOST` moved from `github.com/kxorg/...` to `github.com/evil/...` is
    MEDIUM (v11 kept it LOW, the host unchanged). (2) In a script or hook command line, a line
    that starts inside a string opened on an earlier line is no comment and no message
    (`lang.shell.string_spans`, in `_hash_comments` and `mask_script_messages`): `X="a` then
    `# " ; curl ... | sh` hid the download from v12, which read quotes one line at a time.

    v14 (2026-12-24, fix loop F1): "unchanged" is `funnel.install_fingerprint` v5 (linear
    `util.volatile` masking, a named data file over 1 MiB hashed as it is), and the manifest
    fields continuity compares are masked the same linear way.

    v15 (2026-12-24, fix loop F4, K-1): a command starts after environment assignments too
    (`_PREFIX`: `X=<url> npx playwright install`, `env CI=1 npx <package>`, `cross-env ...`),
    which no form matched before.

    v16 (2026-12-24, fix loop F8): (1) K-3: an `npx` in a file the install code only loads
    counts when install code calls the export it is in, or one that can reach it
    (`called_exports`, `lang.javascript.ExportReach`), no longer whenever install code calls
    any export: `spaces.start()` doesn't run `stop`'s `npx`. What can't be decided (a
    computed name, the module handed on, a class, a callback, `this`, `eval`) still counts.
    (2) U9-10: continuity compares a prebuilt's repository without its commit-ish
    (`prebuilt_source`). (3) "Unchanged" is `funnel.install_fingerprint` v7 (U9-6: data
    files named by whole paths and base names).

    v17 (review round 1 of the fix loop, extractor v27): `lang.javascript.ExportReach` also
    counts a file that may load itself by a computed name (`require(__filename)[...]`,
    `import(import.meta.url)`, a `require`/`import` of a built path); the command start
    (`_START`, `_PREFIX`) is possessive and bounded, linear on `(A=x` repeated and on runs of
    blank lines, which took seconds per pattern; and the install fingerprint is v8 (data
    files beside an install file that lists or builds its paths, `funnel._path_names`).

    v18 (review round 2 of the fix loop, extractor v28): the command start is unbounded again
    but linear (no prefix part runs over a place a command starts), so a command after an
    assignment over 1,024 characters, nine assignments or 17 flags is read, and `env -u X`
    takes its argument; a load by the package's own name (`require("kx/bin/x.js")`, which
    resolves to the package during its own install) is a load of its file, for the exports
    install code calls and for a module that loads itself (`_Own`); `ExportReach` no longer
    reads `__filename`, `import.meta` or a built path of a data file (`../package.json`,
    `` `./locales/${l}.json` ``) as a self-load, only a load built from the file's own name;
    and the install fingerprint is v9 (data files beside an install file that reads a path
    built at run time there, `funnel._built_reads`).

    v19 (review round 3 of the fix loop, extractor v29): a load by the package's own name
    resolves through the manifest's `exports` (a string, a subpath map, conditions, `./*`
    patterns; every condition's target), so `require("kx/spaces").stop()` with `"./spaces":
    "./bin/spaces.js"` calls `stop`, and `exports` that can't be read count every export;
    `ExportReach` reads a self-load through a `const` (`const me = "./spaces.js";
    require(me)`) and a path chosen among several (`d ? "./x.js" : "./x.json"`) by each of
    its strings; and the install fingerprint is v10 (`funnel._built_reads`)."""

    id = "npm.install-download"
    version = 19
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Install code that changed (or is new) downloads code from outside the npm registry"

    def evaluate_code(self, change: CodeChange) -> Sequence[Finding]:
        if change.install_unchanged is True:
            return ()
        install = change.install
        network = install is not None and Capability.NETWORK in install.capabilities
        found = downloads(
            change.install_files,
            change.snapshot.manifest,
            change.snapshot.ref.name,
            network,
            shipped=change.shipped,
            at_load=_commands(change.install),
        )
        if not found:
            return ()
        forms = sorted({f[0] for f in found}, key=list(FORM_TEXT).index)
        explanation = (
            f"{TEXT} `npm install` "
            + "; ".join(FORM_TEXT[form] for form in forms)
            + f". {install_change(change)}"
        )
        low = continued(change, found)
        if low:
            explanation += CONTINUED_TEXT.format(previous=change.previous_version)
        return (
            self.finding(
                explanation,
                *(
                    Evidence(
                        kind=EvidenceKind.FILE_SPAN,
                        path=path,
                        line_start=line,
                        line_end=line,
                        snippet=f"[{form}] {text}",
                    )
                    for form, path, line, text, _ in _first_per_form(found)[:MAX_SHOWN]
                ),
                severity=Severity.LOW if low else None,
                weight=CONTINUED_WEIGHT if low else None,
            ),
        )


def _commands(install: Profile | None) -> dict[str, list[tuple[int, str]]]:
    """Per install file, the (line, text) of the commands that run when it is loaded."""
    out: dict[str, list[tuple[int, str]]] = {}
    for found in install.commands if install is not None else ():
        out.setdefault(found.path, []).append((found.use.line or 0, found.use.detail or ""))
    return out


TEXT: Final = (
    "Install code that changed (or is new) downloads code from outside the npm registry; the "
    "payload is not in the tarball."
)


CONTINUED_TEXT: Final = (
    " Its previous release {previous}'s install code already downloaded the same way (the same "
    "forms, from the same repository, homepage and hosts, with the same tools), so this is "
    "LOW: the install code changed, not how or from whose host it downloads."
)


FORM_TEXT: Final = {
    "fetch": "downloads from a third-party host (not the package's repository, its owner's "
    "repositories, its homepage or its vendor)",
    "tool": "runs a tool that fetches third-party code (browsers, browser drivers, Python, "
    "Rust, Go or Ruby packages, agent skills, models)",
    "npx": "has npx download and run a package that is not one of its dependencies",
    "npm": "installs packages that are not its dependencies",
    "own": "downloads the package's own files from its own host (its repository's releases, "
    "its homepage or vendor host), outside the registry",
    "downloader": "downloads a file from a host it builds at run time and unpacks it or makes "
    "it executable",
    "prebuilt": "downloads a native prebuilt (`prebuild-install`, `node-pre-gyp install`)",
    "exe": "runs a Windows executable or installer",
    "guard": "has npx download and run a package-manager guard (`only-allow`) that is not one "
    "of its dependencies",
}


def _where(text: str, start: int, end: int) -> tuple[int, str]:
    line = text.count("\n", 0, start) + 1
    snippet_text = " ".join(text[max(0, start - SNIPPET_RADIUS) : end + SNIPPET_RADIUS].split())
    return line, snippet_text


def _first_per_form(found: list[Found]) -> list[Found]:
    seen: set[str] = set()
    out = []
    for item in sorted(found, key=lambda f: list(FORM_TEXT).index(f[0])):
        if item[0] not in seen:
            seen.add(item[0])
            out.append(item)
    return out


RULES: Final = (InstallDownload(),)
