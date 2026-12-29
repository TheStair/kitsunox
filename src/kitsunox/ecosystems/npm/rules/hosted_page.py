"""Stage 2 npm artifact rule: a package that is only a web page or a page's script, and that
sends its visitors elsewhere or collects their passwords (the registry used as web hosting).

npm's tarballs are served again by public CDNs (jsDelivr, unpkg) as web pages, so a package can
be a phishing page or redirector that never runs on a developer's machine at all: a link to
`https://unpkg.com/<package>@<version>/index.html` is a page on a trusted host, and a page
anywhere can load a package's script from there. Nothing in Stages 1-4 that looks at what
installing or loading a package does sees it.

**Version 1 (2026-11-13), the decrypting redirector, kept as it was.** The tarball's
`package.json` names an HTML file the package ships as what loading it gives (`main`, or a
string `exports` / `exports["."]`; `MAIN_FIELDS`), the package has at most `MAX_FILES` files,
and one of its HTML or JavaScript files fetches something (`fetch(`, `XMLHttpRequest`,
jQuery's `$.ajax`/`$.get`/`$.post`), decrypts something (`crypto.subtle.decrypt(`, a
CryptoJS cipher's `.decrypt(`) and navigates the visitor away (`location.replace(`,
`location.assign(`, an assignment to `location.href` or `location`). `bfvkjmeikpwhqxc` 1.0.0
and 1.0.1 (OSV-labelled) and `@isla5mic/aasics` 1.0.0-1.0.2 (live, malicious verdict
2026-11-13) are this template (round 11, `docs/proposals/gap-fixes-round11-N1.md`, P5).

**Version 2 (step 4 W19), the hosted page.** The package has at most `MAX_CODE_FILES` files
besides `package.json` that aren't documentation, tests or examples (`util.shipped.
non_executing`), and one HTML or JavaScript file of at most `MAX_SHAPE_BYTES` among them does
one of these:

- **navigates to an external URL**: `location.replace(`/`assign(`, `location.href =`,
  `window.location =` (or `top`, `self`, `parent`, `document`), or an HTML
  `<meta http-equiv="refresh">`, whose value starts with a literal `http(s)://` or `//` URL,
  or with a variable whose declaration in the same file does, at most `MAX_HOPS` declarations
  away (`redirectUrl = 'https://...'; location.href = redirectUrl`, and the
  `finalUrl = urlPath + "#" + email` of the beamglea `redirect-*` packages). The host is
  external: not `localhost` and not a loopback, private or reserved address. Version 3: not
  in a JavaScript file that exports something (`MODULE_EXPORTS`): a library's navigation
  (OAuth sign-in, checkout, app-store links) runs when the application using it calls it;
- **holds a password field and sends off the page's host** in the same file: `type="password"`
  and EmailJS, the Telegram bot API, a Discord webhook or a form-handling service, or a form
  `action`, `fetch(`, `$.post(`, `$.ajax({url:`, `axios.post(`, `sendBeacon(`, an
  `XMLHttpRequest` POST or a `.action =` whose URL is external (a literal, or a variable
  holding one, as above). A page served from a CDN has no server of its own: a relative or
  computed send (`action="/login"`, `fetch(apiUrl)`) is an application's page, served by the
  application (the first live scan fired on four such: a CLI's local web UI, an OAuth
  approval page, an API console's token field, a password-protected page);
- **writes a whole page** with `document.write(` (or `writeln`) of a string, or of a variable
  holding one, that starts `<!DOCTYPE html` or `<html`.

The file size cap is what keeps the rule off applications: the design measured the shape on
9,655 live tarballs and it fired 3 times, all in bundles of 0.7-1.4 MB; with the cap, 0
(`notes/step4/design-6.md`, D8).

**Version 4 (fix loop F5, 2026-12-24).** In a library (a JavaScript file that exports
something, `MODULE_EXPORTS`, now also esbuild/tsup IIFE output and an AMD prologue), each of
the three shapes counts only at a site that runs when a page loads the script (`AtLoad`:
`lang.at_load.load_reach` in its `browser` form), instead of v3's skipping the navigation of
any exporting file: a print helper's `document.write` and an IIFE build's OAuth redirect
are a library's API, while a redirect at the top level of a UMD file is the shape. Pages, SVG
files and scripts that export nothing count every site. More navigation forms (`location =`,
`location["href"] =`, `window.open(url, "_self")`), joined, `atob`-decoded and partly built
URLs, SVG files, and the size cap counted without inline `data:` payloads.

**Version 8 (2026-12-29, decision 0049), the destination the server chooses.** `z123-gate@1.0.4` (a
script for pages; a comment in it says its server counts the visits of each "anti-ban entry") holds
no address: it asks that server for one and goes there. A file with none of version 2's shapes
counts when `lang.answers.server_chosen` finds the whole behaviour in it: a request to an outside
host, its answer in a navigation, and that navigation started by the script itself, not by a
visitor's click.

MEDIUM, weight 3, one finding per version. The harm is to whoever opens the page, not to
whoever installs it; the explanation says so.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import ipaddress
import itertools
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

import tree_sitter as ts

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity, VersionSnapshot
from kitsunox.core.rules import BaseRule
from kitsunox.lang.answers import REQUESTS, server_chosen
from kitsunox.lang.at_load import load_reach
from kitsunox.lang.cursor import too_deep
from kitsunox.lang.javascript import _language, _parser, language_for
from kitsunox.rules.partial import omitted_files
from kitsunox.util import jsonsafe
from kitsunox.util.shipped import non_executing

# Version 1's template.
MAX_FILES: Final = 5
MAX_PAGE_BYTES: Final = 2 * 1024 * 1024
MAIN_FIELDS: Final = ("main", "browser")
SNIPPET_RADIUS: Final = 60
_PAGE: Final = (".html", ".htm", ".xhtml")
_SCRIPT: Final = (*_PAGE, ".js", ".mjs", ".cjs")
# Markup whose scripts run when a browser opens the file (v4, fix loop F5, R8-23: an SVG can
# carry a script and is a common hosted-phishing carrier).
_MARKUP: Final = (*_PAGE, ".svg")
_SHAPE_FILES: Final = (*_SCRIPT, ".svg")
FETCHES: Final = re.compile(
    r"(?<![\w$.])fetch\s*\(|\bXMLHttpRequest\b|\$\s*\.\s*(?:ajax|get|post|getJSON)\s*\("
)
DECRYPTS: Final = re.compile(
    r"\bsubtle\s*\.\s*decrypt\s*\(|\bCryptoJS\s*\.\s*\w+\s*\.\s*decrypt\s*\("
)
NAVIGATES: Final = re.compile(
    r"\blocation\s*\.\s*(?:replace|assign)\s*\("
    r"|\blocation\s*\.\s*href\s*=(?!=)"
    r"|\b(?:window|document|top|self)\s*\.\s*location\s*=(?!=)"
)

# Version 2's hosted page.
MAX_CODE_FILES: Final = 8
MAX_SHAPE_BYTES: Final = 64 * 1024
MAX_HOPS: Final = 2
HEAD_CHARS: Final = 256
# A navigation whose value follows the match (`_head` reads it). v4 (fix loop F5, R8-23): also
# `location["href"] =`, `window["location"] =`, a bare `location = ...` (not a declaration of
# a variable of that name), and `window.open(url, "_self")` (or `_top`, `_parent`).
NAV_SITE: Final = re.compile(
    r"\blocation\s*\.\s*(?:replace|assign)\s*\(\s*"
    r"|\blocation\s*(?:\.\s*href|\[\s*[\"'`]href[\"'`]\s*\])\s*=(?!=)\s*"
    r"|\b(?:window|document|top|self|parent)\s*(?:\.\s*location|\[\s*[\"'`]location[\"'`]\s*\])"
    r"\s*=(?!=)\s*"
    r"|(?<![\w$.])(?<!var )(?<!let )(?<!const )(?P<bare>location)\s*=(?![=>])\s*"
    r"|\bwindow\s*\.\s*open\s*\(\s*"
    r"(?=[^;\n]{0,300}?,\s*[\"'`]_(?:self|top|parent)[\"'`]\s*[,)])"
)
# `atob("aHR0cHM6Ly9...")`: the value is the decoded literal (v4, R8-23).
_ATOB: Final = re.compile(r"""(?:window\s*\.\s*)?atob\s*\(\s*(["'`])([A-Za-z0-9+/=]{4,1024})\1""")
# Literals joined with `+` (`"ht" + "tps://..."`), read as one (v4, R8-23).
_JOINED: Final = re.compile(r"""["'`]\s*\+\s*["'`]""")
# A substitution in a template (`https://${sub}.example.net/`).
_SUBSTITUTION: Final = re.compile(r"\$\{[^{}]*\}")
# An inline `data:` URL's base64 payload (a page's logo, its fonts): not counted towards
# `MAX_SHAPE_BYTES` (v4, R8-23: a phishing page inlines its images and passes 64 KiB with no
# intent to evade). At most `MAX_PAGE_BYTES` are read.
DATA_URL: Final = re.compile(
    r"(data:[\w.+-]+/[\w.+-]+(?:;[\w.+-]+=[\w.+-]+)*;base64,)[A-Za-z0-9+/=]{256,}"
)
META_TAG: Final = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
META_REFRESH: Final = re.compile(r"""http-equiv\s*=\s*\\?["']?\s*refresh\b""", re.IGNORECASE)
META_URL: Final = re.compile(r"""\burl\s*=\s*\\?['"]?\s*""", re.IGNORECASE)
# A URL's host at the start of a literal: `https://host`, `http://host` or `//host`.
URL_HOST: Final = re.compile(
    r"""\s*(?:https?:)?//(\[[^\]\s]*\]|[^/\s'"`\\?#:@]+)(?=[/\s'"`\\?#:]|$)""", re.IGNORECASE
)
PASSWORD: Final = re.compile(r"""\btype\s*=\s*\\?["'`]?password\b""", re.IGNORECASE)
# A send step that counts: a service that takes the data elsewhere by itself, or a send whose
# URL is external (`credential_form`). A page served from a CDN has no server of its own, so a
# relative or same-site send (`action="/login"`, `fetch(apiUrl)`) means the page is an
# application's, served by that application.
SEND_SERVICES: Final = re.compile(
    r"\bemailjs\b|api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks"
    r"|\b(?:formspree\.io|getform\.io|formsubmit\.co|web3forms\.com)\b",
    re.IGNORECASE,
)
# A form's `action` attribute: its URL follows (raw text, not a JavaScript value).
FORM_ACTION: Final = re.compile(r"""<form\b[^>]*?\baction\s*=\s*\\?["']?""", re.IGNORECASE)
# A send in JavaScript: its URL is the value that follows (`value_head`).
SEND_CALLS: Final = re.compile(
    r"(?<![\w$.])fetch\s*\(\s*"
    r"|\$\s*\.\s*post\s*\(\s*"
    r"|\$\s*\.\s*ajax\s*\(\s*\{[^{}]{0,400}?\burl\s*:\s*"
    r"|\baxios\s*\.\s*post\s*\(\s*"
    r"|\bsendBeacon\s*\(\s*"
    r"""|\.\s*open\s*\(\s*\\?["']post\\?["']\s*,\s*"""
    r"|\.\s*action\s*=(?!=)\s*",
    re.IGNORECASE,
)
DOC_WRITE: Final = re.compile(r"\bdocument\s*\.\s*write(?:ln)?\s*\(\s*")
WHOLE_PAGE: Final = re.compile(r"\s*(?:<!doctype\s+html|<html\b)", re.IGNORECASE)
_STRING: Final = re.compile(r"""\\?(["'`])""")
_NAME: Final = re.compile(r"([A-Za-z_$][\w$]*)(?![\w$])(?!\s*[.(\[`])")
# Names a value can start with that are not a variable holding it.
_NOT_A_VARIABLE: Final = frozenset(
    {"new", "await", "this", "typeof", "void", "function", "true", "false", "null"}
    | {"undefined", "window", "document", "location", "self", "top", "parent", "async"}
)


def html_entries(files: Mapping[str, bytes], fallback: Mapping[str, object]) -> list[str]:
    """The shipped HTML files the tarball's `package.json` (or, without one, the registry's
    manifest) names as the package's entry: `main`, `browser`, a string `exports` or
    `exports["."]`."""
    manifest: object = fallback
    raw = files.get("package.json")
    if raw is not None:
        try:
            manifest = jsonsafe.loads(raw)
        except ValueError:
            return []
    if not isinstance(manifest, dict):
        return []
    targets = [manifest.get(field) for field in MAIN_FIELDS]
    exports = manifest.get("exports")
    targets.append(exports.get(".") if isinstance(exports, dict) else exports)
    found = []
    for target in targets:
        if not isinstance(target, str):
            continue
        path = target.strip().removeprefix("./")
        if path.lower().endswith(_PAGE) and path in files and path not in found:
            found.append(path)
    return found


def _evidence(path: str, text: str, start: int, end: int) -> Evidence:
    line = text.count("\n", 0, start) + 1
    around = text[max(0, start - SNIPPET_RADIUS) : end + SNIPPET_RADIUS]
    return Evidence(
        kind=EvidenceKind.FILE_SPAN,
        path=path,
        line_start=line,
        line_end=line,
        snippet=" ".join(around.split()),
    )


@dataclass(frozen=True)
class Head:
    """The literal a value starts with: its first `HEAD_CHARS` characters, where the literal
    is, and the variables it was reached through (`via`, the first one first)."""

    text: str
    at: int
    via: tuple[str, ...] = ()


# A `const`/`let`/`var` declaration (or one after a comma) of any name; group 2 (empty) is
# where its value starts. A lookahead, so that every start is tried, as one name's own search
# did.
_DECLARED: Final = re.compile(
    r"(?=(?:\b(?:const|let|var)\s+|,\s*)([A-Za-z_$][\w$]*)\s*=(?![=>])\s*())"
)


class Values:
    """The values the declarations of one text start with, indexed once (fix loop F2, R8-5):
    each name's declarations (name -> where each value starts, in order) and each name's head
    per hop count, memoised. `value_head` scanned the whole text for each declaration of each
    name it followed, for each site, so 20 sites and 3,000 declarations took 118 s; read here
    it is linear in the text and gives the same heads."""

    def __init__(self, text: str) -> None:
        self.text = text
        self._declared: dict[str, list[int]] | None = None
        self._heads: dict[tuple[str, int], Head | None] = {}

    def head(self, at: int, hops: int = MAX_HOPS) -> Head | None:
        """`value_head(self.text, at, hops)`."""
        text = self.text
        while at < len(text) and text[at] in " \t\r\n(":
            at += 1
        if atob := _ATOB.match(text, at):
            try:
                decoded = base64.b64decode(atob.group(2) + "==", validate=False)
            except binascii.Error, ValueError:
                decoded = b""
            return Head(decoded.decode("latin-1")[:HEAD_CHARS], atob.start())
        if quote := _STRING.match(text, at):
            return Head(text[quote.end() : quote.end() + HEAD_CHARS], quote.start())
        name = _NAME.match(text, at)
        if name is None or hops <= 0 or name.group(1) in _NOT_A_VARIABLE:
            return None
        return self._held(name.group(1), hops)

    def _held(self, name: str, hops: int) -> Head | None:
        key = (name, hops)
        if key in self._heads:
            return self._heads[key]
        if self._declared is None:
            self._declared = {}
            for declaration in _DECLARED.finditer(self.text):
                self._declared.setdefault(declaration.group(1), []).append(declaration.start(2))
        found = None
        for value in self._declared.get(name, ()):
            head = self.head(value, hops - 1)
            if head is not None:
                found = Head(head.text, head.at, (name, *head.via))
                break
        self._heads[key] = found
        return found


def value_head(
    text: str, at: int, hops: int = MAX_HOPS, values: Values | None = None
) -> Head | None:
    """The string literal the JavaScript value at `text[at:]` starts with: a literal there, or
    a variable (followed by `+`, `;` or the end of the value, not a call or a member) whose
    `const`/`let`/`var` declaration in the same text starts with one, at most `hops`
    declarations away. None when the value starts with anything else. `values`: the text's
    declarations already indexed (`Values`), shared by the sites of one file."""
    return (values if values is not None else Values(text)).head(at, hops)


def external_host(head: str) -> str | None:
    """The host of the absolute URL `head` starts with, when it is external: not `localhost`
    (or under it), not a loopback, private, link-local or reserved address, and with a dot
    (or an address). None otherwise, or when the host is built (`${...}`). v4: literals joined
    with `+` are read as one (`"ht" + "tps://..."`), and a host with a substitution in front
    of a domain (`${sub}.example.net`) is that domain; one built whole (`${host}`) is
    still None."""
    head = _JOINED.sub("", head[:HEAD_CHARS])
    match = URL_HOST.match(head)
    if match is None:
        return None
    built = match.group(1)
    if "$" in built or "{" in built:
        built = _SUBSTITUTION.sub("", built)
        if "$" in built or "{" in built or not built.startswith("."):
            return None
        built = built.lstrip(".")
    host = built.strip("[]").rstrip(".").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host if "." in host else None
    return host if address.is_global else None


@dataclass(frozen=True)
class Shape:
    """One hosted-page step found in a file: what it is (for the explanation) and its
    evidence."""

    says: str
    evidence: tuple[Evidence, ...]


# A JavaScript module's exports: its navigation is a library's API (an OAuth, checkout or
# app-store helper the embedding application calls), not a page sending its visitor away.
# v4 (fix loop F5, R8-19): also esbuild's and tsup's IIFE and CommonJS output
# (`__export(src_exports, ...)`, `return __toCommonJS(src_exports)`) and an AMD/UMD prologue.
MODULE_EXPORTS: Final = re.compile(
    r"(?<![\w$.])export\s*(?:default\b|\{|\*|const\b|let\b|var\b|function\b|class\b|async\b)"
    r"|\bmodule\s*\.\s*exports\b|(?<![\w$.])exports\s*\.\s*[\w$]+\s*=(?!=)"
    r"|(?<![\w$.])__(?:toCommonJS|export)\s*\(|\bdefine\s*\.\s*amd\b"
)

# Whether the code at an offset of the file's text runs when the file is loaded.
Keep = Callable[[int], bool]


class AtLoad:
    """Which offsets of a library's script run when a page loads it (v4, fix loop F5, R8-18,
    R8-19, U9-3): `lang.at_load.load_reach` in its `browser` form (top-level code, functions
    called from it or handed to a call, event handlers assigned there), over the text parsed
    as JavaScript. v3 dropped the navigation of any file that exports something, so one
    export line hid a redirect at the top level. A file that can't be followed (nested
    deeper than `lang.cursor.MAX_QUERY_DEPTH`) runs everywhere."""

    def __init__(self, path: str, text: str) -> None:
        self.path = path
        self.text = text
        self._runs: Callable[[ts.Node], bool] | None = None
        self._root: ts.Node | None = None
        self._everywhere = False
        self._ascii = text.isascii()

    def __call__(self, at: int) -> bool:
        if self._root is None and not self._everywhere:
            self._parse()
        if self._everywhere or self._root is None or self._runs is None:
            return True
        offset = at if self._ascii else len(self.text[:at].encode("utf-8", "replace"))
        node = self._root.descendant_for_byte_range(offset, offset + 1)
        return node is None or self._runs(node)

    def _parse(self) -> None:
        language = language_for(self.path) or "javascript"
        parser, _ = _parser(language)
        tree = parser.parse(self.text.encode("utf-8", "replace"))
        if too_deep(tree.root_node):
            self._everywhere = True
            return
        self._root = tree.root_node
        self._runs = load_reach(self._root, _language(language)[0], browser=True)


# What may come before a bare `location = ...` that assigns the page's location, in code a
# page runs (v7, review round 3 of the fix loop): anything but a member's `.`, a name (other
# than a keyword that may come before an expression), `var`/`let`/`const` or a string's quote,
# so `top==self&&location=...`, `x||location=...`, `c?location=...:0` and `void location=...`
# count. v5-v6 listed what could come before it (`;{})>,(:`, a new line, `else`, `do`) and
# missed those. Markup outside a `<script>`, an event attribute or a `javascript:` URL is text
# (`_Markup`): a page's prose or a `<pre>` example navigates nowhere.
_KEYWORDS_BEFORE: Final = frozenset(
    {"else", "do", "void", "typeof", "await", "return", "yield", "case", "throw", "delete",
     "in", "of", "instanceof"}
)  # fmt: skip
_DECLARING: Final = frozenset({"var", "let", "const"})
_TRAILING_WORD: Final = re.compile(r"[\w$]+$")
_HANDLER_ATTRIBUTE: Final = re.compile(r"(?i)(?:\bon[a-z]+\s*=\s*([\"']?)|javascript:)")
# A JavaScript string that holds markup (`_BareAssignments`): a script, an event attribute or
# a `javascript:` URL before the site.
_MARKUP_HINT: Final = re.compile(r"(?i)<script|\bon[a-z]+\s*=|javascript:")
_CODE_CALLS: Final = frozenset({"setTimeout", "setInterval", "eval", "Function", "execScript"})
_MARKUP_CALLS: Final = frozenset(
    {"write", "writeln", "insertAdjacentHTML", "parseFromString", "createContextualFragment"}
)
_MARKUP_PROPERTIES: Final = frozenset({"innerHTML", "outerHTML", "srcdoc"})
MAX_TAG_LOOKBACK: Final = 4096  # characters read back for the tag a site is in
_SCRIPT_OPEN: Final = re.compile(r"(?i)<script\b[^>]*+>")
_SCRIPT_CLOSE: Final = re.compile(r"(?i)</script")


def _code_site(text: str, at: int, floor: int = 0) -> bool:
    """Whether a bare `location` at `at`, in code starting at `floor` (a script's body, an
    event attribute's value, a string given to `setTimeout`), may be the global's assignment
    by what comes before it (`_KEYWORDS_BEFORE`)."""
    start = max(floor, at - 4096)
    before = text[start:at]
    newline = False
    while True:
        trimmed = before.rstrip()
        newline = newline or "\n" in before[len(trimmed) :] or "\r" in before[len(trimmed) :]
        before = trimmed
        if before.endswith("*/") and (opened := before.rfind("/*")) >= 0:
            before = before[:opened]  # a block comment before it
            continue
        line = before.rfind("\n")
        comment = before.find("//", line + 1)
        if comment >= 0 and newline:
            before = before[:comment]  # a line comment on the line before
            continue
        break
    if not before:
        return start == floor
    last = before[-1]
    if last == ".":
        return False
    word = _TRAILING_WORD.search(before)
    if word is not None:
        if word.group() in _DECLARING:
            return False
        return word.group() in _KEYWORDS_BEFORE or newline
    return last not in "\"'`" or newline


class _Markup:
    """Where markup from `floor` to `end` runs code (`_BareAssignments`, v7): its `<script>`
    elements' bodies, found once, and where it first holds a script, an event attribute or a
    `javascript:` URL (`_MARKUP_HINT`)."""

    def __init__(self, text: str, floor: int = 0, end: int | None = None) -> None:
        self.text = text
        self.floor = floor
        stop = len(text) if end is None else end
        self.bodies: list[int] = []
        self.ends: list[int] = []
        at = floor
        while (opened := _SCRIPT_OPEN.search(text, at, stop)) is not None:
            closed = _SCRIPT_CLOSE.search(text, opened.end(), stop)
            self.bodies.append(opened.end())
            self.ends.append(closed.start() if closed is not None else stop)
            if closed is None:
                break
            at = closed.end()
        hint = _MARKUP_HINT.search(text, floor, stop)
        self.hint = hint.start() if hint is not None else stop

    def __call__(self, at: int) -> bool:
        """Whether a bare `location` at `at` is code a page runs: in a `<script>` element,
        an event attribute's value (`<body onload="location=...">`) or a `javascript:` URL,
        and may assign the global there (`_code_site`)."""
        index = bisect.bisect_right(self.bodies, at) - 1
        if index >= 0 and at < self.ends[index]:
            return _code_site(self.text, at, self.bodies[index])
        base = max(self.floor, at - MAX_TAG_LOOKBACK)
        region = self.text[base:at]
        tag = region.rfind("<")
        if tag < 0 or tag < region.rfind(">"):
            return False  # text between tags
        handlers = list(_HANDLER_ATTRIBUTE.finditer(region, tag))
        if not handlers:
            return False
        handler = handlers[-1]
        quote = handler.group(1)
        if quote and quote in region[handler.end() :]:
            return False  # the attribute's value closed before the site
        return _code_site(self.text, at, base + handler.end())


class _BareAssignments:
    """Whether a bare `location = ...` at an offset of a file assigns the global `location`
    (`static.html-redirector` v5, review round 1 of the fix loop). In JavaScript or TypeScript,
    by the tree: an assignment expression whose left side is the name, not a class field, a
    default value of a parameter or a destructured name, or a later declarator of a `var`
    list (`class Geo { location = "https://..." }` was MEDIUM). In a page's markup, by what
    comes before it (`_statement_start`). A file too deep to parse counts every such site.
    v6 (review round 2): in a string of a JavaScript file (markup written with
    `document.write` or `innerHTML`, code given to `setTimeout`), by the markup rule from the
    string's start. v7 (review round 3): a string only when it is code (`setTimeout`'s,
    `eval`'s, `Function`'s), or markup (written with `document.write`, assigned to
    `innerHTML`, or holding a `<script>`, an event attribute or a `javascript:` URL before
    the site), by the code or the markup rule; a help text or a config template that starts
    a line with `location = "https://..."` navigates nowhere."""

    def __init__(self, path: str, text: str) -> None:
        self.text = text
        self.root: ts.Node | None = None
        self.everywhere = False
        self.ascii = text.isascii()
        self.language = language_for(path)
        self._bytes: bytes | None = None
        self._markup: _Markup | None = None
        self._strings: dict[int, _Markup] = {}  # by where a string's text starts
        self._uses: dict[int, str | None] = {}  # by where a string starts
        if self.language is not None:
            parser, _ = _parser(self.language)
            tree = parser.parse(text.encode("utf-8", "replace"))
            if too_deep(tree.root_node):
                self.everywhere = True
            else:
                self.root = tree.root_node

    def __call__(self, at: int) -> bool:
        if self.everywhere:
            return True
        if self.root is None:
            if self._markup is None:
                self._markup = _Markup(self.text)
            return self._markup(at)
        offset = at if self.ascii else len(self.text[:at].encode("utf-8", "replace"))
        node = self.root.descendant_for_byte_range(offset, offset + len("location"))
        string = node
        while string is not None and string.type in ("string_fragment", "escape_sequence"):
            string = string.parent
        if string is not None and string.type in ("string", "template_string"):
            begin = string.start_byte + 1
            if self.ascii:
                floor = at - (offset - begin)
            else:
                if self._bytes is None:
                    self._bytes = self.text.encode("utf-8", "replace")
                floor = at - len(self._bytes[begin:offset].decode("utf-8", "replace"))
            floor = max(0, floor)
            key = string.start_byte
            if key not in self._uses:
                self._uses[key] = _string_use(string, self.text)
            use = self._uses[key]
            if use == "code":
                return _code_site(self.text, at, floor)
            markup = self._strings.get(floor)
            if markup is None:
                ending = max(offset, string.end_byte - 1)
                if self.ascii:
                    stop = at + (ending - offset)
                else:
                    held = (self._bytes or b"")[offset:ending]
                    stop = at + len(held.decode("utf-8", "replace"))
                markup = self._strings[floor] = _Markup(self.text, floor, stop)
            if use == "markup" or markup.hint < at:
                return markup(at)
            return False
        if node is None or node.type != "identifier":
            return False
        parent = node.parent
        if parent is None or parent.type != "assignment_expression":
            return False
        left = parent.child_by_field_name("left")
        return left is not None and (left.start_byte, left.end_byte) == (
            node.start_byte,
            node.end_byte,
        )


def _string_use(string: ts.Node, text: str = "") -> str | None:
    """What a JavaScript string is used as (`_BareAssignments`): `code` given to a call that
    runs it, `markup` written into a page, through `+`, parentheses and templates, and
    through the name a declarator gives it (`const c = "location=..."; setTimeout(c)`, read
    in `text`); else None."""
    node = string
    for _ in range(16):
        parent = node.parent
        if parent is None:
            return None
        if parent.type in ("binary_expression", "parenthesized_expression", "template_substitution",
                           "template_string"):  # fmt: skip
            node = parent
            continue
        if parent.type == "arguments":
            call = parent.parent
            callee = None
            if call is not None:
                callee = call.child_by_field_name("function") or call.child_by_field_name(
                    "constructor"
                )
            name = (callee.text or b"").decode("utf-8", "replace") if callee is not None else ""
            last = name.rsplit(".", 1)[-1].strip()
            if last in _CODE_CALLS:
                return "code"
            return "markup" if last in _MARKUP_CALLS else None
        if parent.type == "assignment_expression":
            left = parent.child_by_field_name("left")
            prop = left.child_by_field_name("property") if left is not None else None
            if prop is not None and (prop.text or b"").decode() in _MARKUP_PROPERTIES:
                return "markup"
            if left is not None and left.type == "identifier" and text:
                return _name_use((left.text or b"").decode("utf-8", "replace"), text)
            return None
        if parent.type == "variable_declarator" and text:
            bound = parent.child_by_field_name("name")
            if bound is not None and bound.type == "identifier":
                return _name_use((bound.text or b"").decode("utf-8", "replace"), text)
        return None
    return None


def _name_use(name: str, text: str) -> str | None:
    """What a name holding a string is given to in the file (`_string_use`): a call that runs
    code, or a page's markup."""
    word = re.escape(name)
    if re.search(rf"(?<![\w$.])(?:{'|'.join(sorted(_CODE_CALLS))})\s*\(\s*{word}(?![\w$])", text):
        return "code"
    markup = "|".join(sorted(_MARKUP_CALLS))
    if re.search(
        rf"\.(?:{markup})\s*\((?:[^()]{{0,200}},)?\s*{word}(?![\w$])"
        rf"|\.(?:{'|'.join(sorted(_MARKUP_PROPERTIES))})\s*\+?=\s*{word}(?![\w$])",
        text,
    ):
        return "markup"
    return None


def library_keep(path: str, text: str) -> Keep | None:
    """For a JavaScript file that exports something (`MODULE_EXPORTS`): which of its sites
    count, those that run at load (`AtLoad`); None (every site counts) for a page, an SVG
    and a script that exports nothing."""
    if path.lower().endswith(_MARKUP) or not MODULE_EXPORTS.search(text):
        return None
    return AtLoad(path, text)


def navigation(
    path: str, text: str, values: Values | None = None, keep: Keep | None = None
) -> Shape | None:
    """The first navigation in `text` to an external URL (module docstring), among the sites
    `keep` takes (v4: in a library, those that run at load, `library_keep`; v3 skipped a file
    that exports anything)."""
    values = values if values is not None else Values(text)
    assigns: _BareAssignments | None = None
    for site in NAV_SITE.finditer(text):
        if site.group("bare") is not None:
            assigns = assigns or _BareAssignments(path, text)
            if not assigns(site.start()):
                continue
        head = values.head(site.end())
        host = external_host(head.text) if head is not None else None
        if head is None or host is None or (keep is not None and not keep(site.start())):
            continue
        evidence = [_evidence(path, text, site.start(), site.end())]
        if head.via:
            evidence.append(_evidence(path, text, head.at, head.at + 1))
            held = f"a URL held in `{head.via[0]}`"
            return Shape(f"sends the visitor to `{host}` ({held})", tuple(evidence))
        return Shape(f"sends the visitor to `{host}` (a literal URL)", tuple(evidence))
    for tag in META_TAG.finditer(text):
        url = META_URL.search(tag.group(0)) if META_REFRESH.search(tag.group(0)) else None
        host = external_host(tag.group(0)[url.end() :]) if url is not None else None
        if host is not None and (keep is None or keep(tag.start())):
            meta = (_evidence(path, text, tag.start(), tag.end()),)
            return Shape(f"sends the visitor to `{host}` (a meta refresh)", meta)
    return None


def external_send(
    text: str, values: Values | None = None, keep: Keep | None = None
) -> tuple[re.Match[str], str] | None:
    """The first step in `text` that sends data off the page's host: a service that takes it
    elsewhere (`SEND_SERVICES`), a form `action`, or a `fetch`/`$.post`/`$.ajax`/
    `axios.post`/`sendBeacon`/`XMLHttpRequest` POST/`.action =` whose URL is an external
    literal (or a variable holding one, `value_head`); with what it sends to. Only steps
    `keep` takes (v4, `library_keep`)."""

    def kept(at: int) -> bool:
        return keep is None or keep(at)

    for service in SEND_SERVICES.finditer(text):
        if kept(service.start()):
            return service, service.group(0)
    for action in FORM_ACTION.finditer(text):
        host = external_host(text[action.end() : action.end() + HEAD_CHARS])
        if host and kept(action.start()):
            return action, host
    values = values if values is not None else Values(text)
    for call in SEND_CALLS.finditer(text):
        head = values.head(call.end())
        if head is not None and (host := external_host(head.text)) and kept(call.start()):
            return call, host
    return None


def credential_form(
    path: str, text: str, values: Values | None = None, keep: Keep | None = None
) -> Shape | None:
    """A password field and a step that sends what is typed off the page's host, in one
    file; in a library, a send that runs at load (v4, `library_keep`)."""
    password = PASSWORD.search(text)
    sends = external_send(text, values, keep) if password is not None else None
    if password is None or sends is None:
        return None
    step, to = sends
    evidence = (
        _evidence(path, text, password.start(), password.end()),
        _evidence(path, text, step.start(), step.end()),
    )
    return Shape(f"has a password field and sends what is typed to `{to}`", evidence)


def page_writer(
    path: str, text: str, values: Values | None = None, keep: Keep | None = None
) -> Shape | None:
    """A `document.write` of a whole HTML page (a literal, or a variable holding one); in a
    library, one that runs at load (v4, R8-18: a "print this element" helper an application
    calls writes a page into the window it opens)."""
    values = values if values is not None else Values(text)
    for site in DOC_WRITE.finditer(text):
        head = values.head(site.end())
        if (
            head is not None
            and WHOLE_PAGE.match(head.text)
            and (keep is None or keep(site.start()))
        ):
            evidence = (_evidence(path, text, site.start(), site.end()),)
            return Shape("writes a whole HTML page with `document.write`", evidence)
    return None


SHAPES: Final = (navigation, credential_form, page_writer)


def hosted_page(path: str, text: str) -> tuple[Shape, ...]:
    """Version 2's shapes found in one HTML, SVG or JavaScript file's text (its declarations
    indexed once for all of them, `Values`; in a library, only sites that run at load,
    `library_keep`); without any, v8's (`answered_navigation`)."""
    values = Values(text)
    keep = library_keep(path, text)
    shapes = tuple(
        shape for find in SHAPES if (shape := find(path, text, values, keep)) is not None
    )
    if not shapes and (asked := answered_navigation(path, text)) is not None:
        return (asked,)
    return shapes


# What makes a page run code by itself besides its scripts: `<body onload="start()">`.
_ONLOAD: Final = re.compile(r"""(?i)\bonload\s*=\s*(["'])((?:(?!\1).){1,2000})\1""", re.DOTALL)


# What a script that sends its visitor somewhere names (`answered_navigation`).
_PAGE_WORDS: Final = ("location", "window", "document", "navigation", "open(")


def page_script(text: str) -> str:
    """The JavaScript a page runs, at its place in the page (v8): the bodies of its `<script>`
    elements and its `onload` attributes, everything else blanked but for line breaks, with a
    `;` after each. An `onload` value that holds a `<script>` element is left out."""
    spans: list[tuple[int, int]] = []
    handlers: list[tuple[int, int]] = []
    markup = _Markup(text)
    for start, end in zip(markup.bodies, markup.ends, strict=True):
        spans.append((start, end))
    starts = [start for start, _ in spans]
    for match in _ONLOAD.finditer(text):
        # beside the scripts: the spans must not overlap, or what follows loses its place
        after = bisect.bisect_left(starts, match.start(2))
        if (after == 0 or spans[after - 1][1] <= match.start(2)) and (
            after == len(starts) or match.end(2) < starts[after]
        ):
            handlers.append(match.span(2))
    out = []
    at = 0
    for start, end in sorted((*spans, *handlers)):
        out.append(re.sub(r"[^\n]", " ", text[at:start]))
        out.append(text[start:end])
        at = end
        if at < len(text):
            out.append(";" if text[at] != "\n" else "\n")
            at += 1
    return "".join((*out, re.sub(r"[^\n]", " ", text[at:])))


def answered_navigation(path: str, text: str) -> Shape | None:
    """v8 (decision 0049): the script asks an outside server for an address when a page loads
    it, and sends the visitor to the answer (`lang.answers.server_chosen`)."""
    if not REQUESTS.search(text) or not any(word in text for word in _PAGE_WORDS):
        return None
    script = page_script(text) if path.lower().endswith(_MARKUP) else text
    content = script.encode("utf-8", "replace")
    language = language_for(path) or "javascript"
    library = library_keep(path, text) is not None
    found = server_chosen(content, language, external_host, library=library)
    if found is None:
        return None

    def evidence(span: tuple[int, int]) -> Evidence:
        start, end = (len(content[:at].decode("utf-8", "replace")) for at in span)
        return _evidence(path, text, start, end)

    return Shape(
        f"asks `{found.host}` where to go when a page loads it, and sends the visitor to the "
        "address in the answer: the package holds no destination, and the server can choose a "
        "different one for each visitor",
        tuple(evidence(s) for s in (found.literal, found.request, found.navigation)),
    )


def shape_text(content: bytes) -> str | None:
    """The text the hosted-page shapes read: the file's, when it has at most
    `MAX_SHAPE_BYTES` bytes, or (v4) at most that many characters once inline `data:` URLs'
    payloads are cut (`DATA_URL`; files up to `MAX_PAGE_BYTES`). None for a bigger file."""
    if len(content) <= MAX_SHAPE_BYTES:
        return content.decode("utf-8", "replace")
    if len(content) > MAX_PAGE_BYTES or b";base64," not in content:
        return None
    text = DATA_URL.sub(r"\1", content.decode("utf-8", "replace"))
    return text if len(text) <= MAX_SHAPE_BYTES else None


def shipped_files(files: Mapping[str, bytes], limit: int = MAX_CODE_FILES) -> list[str]:
    """The package's files besides `package.json` that aren't documentation, tests or
    examples (`util.shipped.non_executing`), including those a partial read left out. Stops
    after `limit` + 1: a bigger package is no hosted page, whatever its exact count."""
    found: list[str] = []
    for path in itertools.chain(files, (o.path for o in omitted_files(files))):
        if path != "package.json" and not non_executing(path):
            found.append(path)
            if len(found) > limit:
                break
    return found


class HtmlRedirector(BaseRule):
    """A small package that is a web page or a page's script which redirects its visitors,
    collects passwords or writes a whole page, or version 1's decrypting redirector (module
    docstring)."""

    id = "static.html-redirector"
    # v3 (step 4 review fixes): a JavaScript module that exports something has no navigation
    # shape (a 3-file OAuth helper setting `window.location.href` to GitHub's authorize URL was
    # MEDIUM on every release).
    # v4 (fix loop F5): in a library (a script that exports something, also esbuild/tsup IIFE
    # output), each of the three shapes counts only at a site that runs at load (`AtLoad`:
    # R8-18, R8-19, U9-3); more navigation forms, joined, decoded and partly built URLs, SVG
    # files, and the size cap without inline `data:` payloads (R8-23).
    # v5 (review round 1 of the fix loop): a function handed on by name (`addEventListener(
    # "submit", send)`, `setTimeout(go)`, `window.onload = go`) runs when that does, as an
    # inline one did (`lang.at_load`); a bare `location = ...` counts only as an assignment
    # (not a class field, a default value or a later declarator; `_BareAssignments`).
    # v6 (review round 2 of the fix loop): in a library page script any mention of a
    # function's name that runs reaches it (`send.bind(...)`, an alias, `el["onsubmit"] =
    # send`, `{ handleEvent: send }`), but not one only wrapped for export (`export default
    # memo(View)`, an imported HOC's exported result; `lang.at_load._Reach`); a bare
    # `location=` in markup also after a new line, a comment, a comma, `else` or an event
    # attribute's quote, and in markup or code held in a JavaScript string.
    # v7 (review round 3 of the fix loop): a bare `location=` in code a page runs counts
    # after anything but a member's `.`, a name or a declaration (`top==self&&location=`,
    # `x||`, `c?`, `void`, `await`), and only in a `<script>`, an event attribute, a
    # `javascript:` URL, or a JavaScript string that is code (`setTimeout`'s) or markup
    # (written into a page, or holding a script or a handler): a help text, a config
    # template, a docs string or a page's prose that starts a line with `location = "..."`
    # navigates nowhere. In a page script a function kept in an object or a name that is only
    # exported (`const auth = { login }; export default auth`, `window.GhAuth = {...}`)
    # doesn't run, and a wrapper counts only from its library (`lang.at_load`).
    # v8 (decision 0049): a page script that asks an outside server for the address and goes
    # there by itself (`answered_navigation`).
    version = 8
    severity = Severity.MEDIUM
    weight = 3.0
    title = "The package is a web page that sends its visitors elsewhere or collects passwords"

    def evaluate_artifact(
        self, snapshot: VersionSnapshot, files: Mapping[str, bytes]
    ) -> Sequence[Finding]:
        shipped = shipped_files(files)
        small = 0 < len(shipped) <= MAX_CODE_FILES
        if len(files) > MAX_FILES and not small:
            return ()
        entries = html_entries(files, snapshot.manifest)
        decrypting = self._decrypting(files, entries)
        if decrypting is not None:
            return (decrypting,)
        if not small:
            return ()
        for path in [*entries, *sorted(p for p in files if p not in entries)]:
            if not path.lower().endswith(_SHAPE_FILES) or non_executing(path):
                continue
            text = shape_text(files[path])
            if text is None:
                continue
            shapes = hosted_page(path, text)
            if not shapes:
                continue
            return (
                self.finding(
                    f"The package is small ({len(shipped)} "
                    f"{'file' if len(shipped) == 1 else 'files'} besides `package.json` that "
                    f"aren't documentation, tests or examples), and `{path}` "
                    f"{'; it '.join(shape.says for shape in shapes)}. npm's CDNs (jsDelivr, "
                    "unpkg) serve a package's files as web pages on a trusted host, so a "
                    "package like this can be a phishing page or redirector; it harms people "
                    "who open the page, not whoever installs it.",
                    *(e for shape in shapes for e in shape.evidence),
                ),
            )
        return ()

    def _decrypting(self, files: Mapping[str, bytes], entries: Sequence[str]) -> Finding | None:
        """Version 1's template: an HTML entry, at most `MAX_FILES` files, and one file that
        fetches, decrypts and navigates away."""
        if len(files) > MAX_FILES or not entries:
            return None
        for path in [*entries, *sorted(p for p in files if p not in entries)]:
            content = files[path]
            if not path.lower().endswith(_SCRIPT) or len(content) > MAX_PAGE_BYTES:
                continue
            text = content.decode("utf-8", "replace")
            fetched, decrypted, navigated = (
                FETCHES.search(text),
                DECRYPTS.search(text),
                NAVIGATES.search(text),
            )
            if fetched is None or decrypted is None or navigated is None:
                continue
            return self.finding(
                f"The package is a web page (`{entries[0]}` is its entry, "
                f"{len(files)} files in all), and `{path}` fetches a value, decrypts it "
                "and sends the visitor elsewhere: where it redirects is hidden from the "
                "package. The registry (and the CDNs that serve its files) used as web "
                "hosting for a cloaked redirector; it harms people who open the page, "
                "not whoever installs it.",
                *(
                    _evidence(path, text, m.start(), m.end())
                    for m in (fetched, decrypted, navigated)
                ),
            )
        return None


RULES: Final = (HtmlRedirector(),)
