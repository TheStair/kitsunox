"""npm rules for packages that attack the registry's website or an installer rather than the
user's code (Stage 2, step 4 M3, decision 0045).

npmjs.com renders a package's manifest fields (its description, keywords, homepage, repository,
bugs and funding links, its author) and its readme. The `@bebiks-*` packages of 2026-12-18
(OSV MAL-2026-22209, -22210, -22211, -22216) probe that rendering: `javascript:` URLs in every
link field, `<script>` and `onerror=` in the description and keywords, an RST readme with a
`.. raw:: html` block of `<img onerror=...>` beacons, a `README.html` with a `<script>`, a
`javascript:` link and an `<iframe srcdoc>`, each beaconing to its own host. A fifth ships a
tar member whose PAX path leaves the extraction directory (`package/../../../../tmp/...`). None
of them has a line of code worth a rule, so every rule but these scored them 0.

- `npm.manifest.markup` (MEDIUM, weight 3): markup that runs script where a page renders the
  manifest. A link field (`homepage`, `repository`, `bugs`, `funding`, `author`,
  `contributors`) whose URL is `javascript:`, `vbscript:` or `data:text/html`; or, in a text
  field (`description`, `keywords`, the author's name, the `readme` field) or a readme at the
  package's root (`README.md`, `README.html`, `README.rst`, ...; npmjs.com renders a Markdown
  readme's raw HTML too, which `test-mxss-small@1.0.3` probes), a `<script>` element with a
  body (or, in a manifest field, a `src`), a tag with an event handler attribute
  (`onerror=`; not a JSX `onClick={...}`, nor a fallback that only sets `this.`), an `<iframe
  srcdoc>`, or a `javascript:` link (`href=`, `src=`, a Markdown `](javascript:...)`; not an
  inert `javascript:void(0)`). A Markdown or RST readme's code (fenced blocks, indented
  blocks of four spaces, inline code spans) is left out: documentation shows such markup
  there. v3: a Markdown readme that loads the package's own browser build from an npm CDN and
  then shows it in use as plain HTML (`qplayjs@8.6.0`) is documentation too, unless the script
  does something a probe does (`_ACTS`). v2 (review of step 4): an indented line is code only
  where CommonMark starts a code block (after a blank line, a heading or more code; in a list
  item four columns past its content), so markup indented under `- usage` is read; a quoted
  `>` or `<` in an attribute no longer ends the tag; every pattern is linear on crafted text.
  Both the registry's metadata (what the website renders) and the tarball's `package.json` (the
  `readme` field only lives there) are read.
- `npm.artifact.path-traversal` (HIGH, weight 5): a tar member whose path, PAX headers
  applied, is absolute or climbs out with `..` (`util.archive.extract_tar_gz` skips such a
  member as an `unsafe path`; this rule reports it). An extractor that honours the path writes
  outside the directory it unpacks into; `npm pack` never writes one.

Both read every version Stage 2 reads (artifact rules), whatever changed.
"""

from __future__ import annotations

import bisect
import html
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity, VersionSnapshot
from kitsunox.core.rules import BaseRule
from kitsunox.ecosystems.npm.rules.metadata import snippet
from kitsunox.util import jsonsafe

MAX_SHOWN: Final = 4
SNIPPET_RADIUS: Final = 80
MAX_TEXT_CHARS: Final = 512 * 1024  # of one text field or README.html read
LINK_FIELDS: Final = ("homepage", "repository", "bugs", "funding", "author", "contributors")
TEXT_FIELDS: Final = ("description", "keywords", "author", "readme")
# The schemes a browser runs as script, or renders as a page of the link's own making.
# Browsers drop ASCII whitespace and control characters inside a scheme (`java\tscript:`).
_SCRIPT_SCHEME: Final = re.compile(r"(?:javascript|vbscript|data:text/html)", re.IGNORECASE)
_URL_NOISE: Final = re.compile(r"[\x00-\x20]+")
# A `javascript:` URL that does nothing: a placeholder link, not script.
_INERT: Final = re.compile(r"javascript:(?:void\(0\)|void0)?;?", re.IGNORECASE)
# The inside of a tag: quoted attribute values may hold `<` and `>`; anything else stops at
# the next `<` or `>`. Every repeat is possessive or bounded by the next `<`, so a crafted text
# of many unclosed tags is read in linear time (review of step 4: `[^>]*` was quadratic).
_IN_TAG: Final = r"(?>[^<>\"']|\"[^\"]*+\"|'[^']*+'|[\"'])"
# Markup that runs script once rendered as HTML.
_MARKUP: Final = re.compile(
    # a script element with a body: "load <script> tags" names one, runs nothing
    rf"<script\b{_IN_TAG}*+>(?=\s*+[^\s<])[^<]*+</script\s*>"
    # a tag with an event handler attribute; `onClick={...}` is JSX, not HTML, and a handler
    # that only changes its own element is a fallback (`onerror="this.style.display='none'"`,
    # `vaporcss`)
    rf"|<[a-z][\w-]*+{_IN_TAG}*?[\s/\"']on[a-z]{{3,}}+\s*+=\s*+(?!\{{)"
    r"(?!\"\s*(?:this\.[^\";]*(?:;\s*|(?=\")))+\")(?!'\s*(?:this\.[^';]*(?:;\s*|(?=')))+')"
    rf"|<iframe\b{_IN_TAG}*?\bsrcdoc\s*="
    # a link or source that is script, not an inert one (`javascript:void(0)`, `crossbit`)
    r"|\b(?:href|src|action|formaction|xlink:href)\s*=\s*[\"']?\s*(?:javascript|vbscript):"
    r"(?!\s*(?:void\s*\(\s*0\s*\)|void\s+0)?\s*;?\s*[\"'\s>])"
    r"|\]\(\s*(?:javascript|vbscript):(?!\s*(?:void\s*\(\s*0\s*\)|void\s+0)?\s*;?\s*\))",
    re.IGNORECASE,
)
# A script element with a source counts in a manifest field, not in a readme file: a README
# that embeds a project's widget (`<script src="widget.js">`, `@aitherium/awsh`) is a page of
# its own that the registry strips, not a probe.
_SCRIPT_SOURCE: Final = re.compile(rf"<script\b{_IN_TAG}*?\bsrc\s*=", re.IGNORECASE)
# A whole script element, and the npm CDNs a readme loads its own package from.
_INLINE_SCRIPT: Final = re.compile(rf"<script\b{_IN_TAG}*+>[^<]*+</script\s*>", re.IGNORECASE)
_OWN_BUILD: Final = (
    r"<script\s+src\s*=\s*[\"']https://(?:cdn\.jsdelivr\.net/npm|unpkg\.com)/{name}[@/]"
)
# What a probe's script does: a request, a dialog, the page's address, cookies or content, or a
# name spelled so that none of these is seen (a string index, an escape).
_ACTS: Final = re.compile(
    r"\b(?:fetch|alert|confirm|prompt|eval|atob|Function|import|setTimeout|setInterval)\s*[(`]"
    r"|XMLHttpRequest|sendBeacon|WebSocket|EventSource|\bImage\b|cookie|(?:local|session)Storage"
    r"|\blocation\b|document\s*\.\s*write|(?:inner|outer|insertAdjacent)HTML|srcdoc|createElement"
    r"|\b(?:top|parent|opener|self|globalThis)\b|\.\s*src\s*=|\[\s*[\"'`]|\\[ux]|\son[a-z]{3,}+\s*=",
    re.IGNORECASE,
)
# A cheap test before `_MARKUP`: an event handler may follow a quoted `>` (`alt=">"`).
_MARKUP_GATE: Final = re.compile(
    r"<script|<iframe|[\s/\"']on[a-z]{3,}+\s*+=|script:", re.IGNORECASE
)
# Code in a Markdown or RST readme: fenced blocks, indented blocks (four spaces or a tab) and
# inline code spans. Documentation shows markup there; npmjs.com escapes it. Repeats are
# possessive: a long backtick run with no newline was quadratic (review of step 4).
_FENCED: Final = re.compile(
    r"^[ \t]*+(`{3,}+|~{3,}+)[^\n]*+\n.*?(?:^[ \t]*+\1[ \t]*+$|\Z)", re.M | re.S
)
_TICKS: Final = re.compile(r"`+")
# A list item (CommonMark): its indent, a bullet or `1.`/`1)`, then its content.
_ITEM: Final = re.compile(r"( *+)([-*+]|\d{1,9}[.)])(?:([ \t]+)(?=\S)|[ \t]*$)")
_HEADING: Final = re.compile(r" {0,3}#{1,6}(?:[ \t]|$)")
# The readme files at the package's root that a registry page renders (`README.md`,
# `README.html`, `readme.rst`, `README`).
README: Final = re.compile(r"readme(?:\.(?:md|markdown|mdown|mkd|html?|rst|txt))?", re.IGNORECASE)
README_HTML: Final = re.compile(r"readme\.html?", re.IGNORECASE)


def script_url(value: str) -> bool:
    """Whether a link's URL runs script when followed (`_SCRIPT_SCHEME`), its HTML character
    references decoded and whitespace dropped as a browser reads a scheme."""
    cleaned = _URL_NOISE.sub("", html.unescape(value)).removeprefix("git+")
    return _SCRIPT_SCHEME.match(cleaned) is not None and _INERT.fullmatch(cleaned) is None


def without_code(text: str) -> str:
    """`text` with a readme's code blanked (`_FENCED`, indented blocks, inline spans), its lines
    and offsets kept. As CommonMark reads it, an indented line is code only where a code block
    may start (after a blank line, a heading or more code, never inside a paragraph) and, in a
    list item, only four columns past the item's content: markup indented under `- usage` is
    rendered (review of step 4)."""
    text = _FENCED.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)
    lines = text.split("\n")
    content: int | None = None  # the open list item's content column
    kind = "heading"  # of the last line that was not blank: code, heading or text
    blank = True
    for index, line in enumerate(lines):
        expanded = line.expandtabs(4)
        stripped = expanded.lstrip(" ")
        if not stripped:
            blank = True
            continue
        indent = len(expanded) - len(stripped)
        item = _ITEM.match(expanded)
        if content is not None and indent < content and blank and item is None:
            content = None  # the list ended
        code_from = 4 if content is None else content + 4
        if indent >= code_from and (blank or kind in ("code", "heading")):
            lines[index] = " " * len(line)
            kind, blank = "code", False
            continue
        if item is not None:
            spaces = len(item.group(3) or "")
            marker = len(item.group(1)) + len(item.group(2))
            content = marker + (spaces if 0 < spaces <= 4 else 1)
            kind = "text"
        else:
            kind = "heading" if _HEADING.match(line) else "text"
        blank = False
        lines[index] = _inline_blanked(line)
    return "\n".join(lines)


def _inline_blanked(line: str) -> str:
    """`line` with its inline code spans blanked: a backtick run up to the next run of the same
    length (CommonMark). Runs are paired through an index by length, so it is linear."""
    runs = [(m.start(), m.end()) for m in _TICKS.finditer(line)]
    if len(runs) < 2:
        return line
    by_length: dict[int, list[int]] = {}
    for index, (start, end) in enumerate(runs):
        by_length.setdefault(end - start, []).append(index)
    out = list(line)
    index = 0
    while index < len(runs):
        start, end = runs[index]
        same = by_length[end - start]
        after = bisect.bisect_right(same, index)
        if after == len(same):
            index += 1
            continue
        close = same[after]
        out[start : runs[close][1]] = " " * (runs[close][1] - start)
        index = close + 1
    return "".join(out)


def _usage_of(name: str, text: str) -> Callable[[re.Match[str]], bool]:
    """Whether a match in the readme `text` of package `name` only shows the package in use: a
    script that does nothing a probe does (`_ACTS`), in a readme that loads the package's own
    build from an npm CDN (`qplayjs`)."""
    own = re.search(_OWN_BUILD.format(name=re.escape(name)), text, re.IGNORECASE)

    def usage(match: re.Match[str]) -> bool:
        script = match.group(0)
        return (
            own is not None
            and _INLINE_SCRIPT.fullmatch(script) is not None
            and _ACTS.search(script) is None
        )

    return usage


def markup(text: str, *, readme: bool = False, package: str | None = None) -> re.Match[str] | None:
    """The first markup in `text` that runs script once rendered (`_MARKUP`; outside a readme
    file, `_SCRIPT_SOURCE` too). `package`: whose Markdown readme it is, to leave out its own
    usage (`_usage_of`)."""
    if not _MARKUP_GATE.search(text):
        return None
    usage = _usage_of(package, text) if package is not None else lambda _: False
    first = next((m for m in _MARKUP.finditer(text) if not usage(m)), None)
    found = [m for m in (first, None if readme else _SCRIPT_SOURCE.search(text)) if m]
    return min(found, key=lambda m: m.start()) if found else None


def _links(field: str, value: object) -> Iterator[tuple[str, str]]:
    """(field path, URL) of each link a link field holds: a string, an object's `url` (and an
    author's `url`), or a list of either (`funding`, `contributors`)."""
    if isinstance(value, str):
        yield field, value
    elif isinstance(value, Mapping):
        url = value.get("url")
        if isinstance(url, str):
            yield f"{field}.url", url
    elif isinstance(value, list):
        for index, item in enumerate(value[:50]):
            yield from _links(f"{field}[{index}]", item)


def _texts(field: str, value: object) -> Iterator[tuple[str, str]]:
    """(field path, text) of a text field: a string, each keyword, an author's `name`."""
    if isinstance(value, str):
        yield field, value[:MAX_TEXT_CHARS]
    elif isinstance(value, list):
        for index, item in enumerate(value[:200]):
            if isinstance(item, str):
                yield f"{field}[{index}]", item[:MAX_TEXT_CHARS]
    elif isinstance(value, Mapping):
        name = value.get("name")
        if isinstance(name, str):
            yield f"{field}.name", name[:MAX_TEXT_CHARS]


def _around(text: str, match: re.Match[str]) -> str:
    start = max(0, match.start() - SNIPPET_RADIUS)
    return " ".join(text[start : match.end() + SNIPPET_RADIUS].split())


def _packed(files: Mapping[str, bytes]) -> dict[str, object]:
    raw = files.get("package.json")
    if raw is None:
        return {}
    try:
        packed = jsonsafe.loads(raw)
    except ValueError:
        return {}
    return packed if isinstance(packed, dict) else {}


class ManifestMarkup(BaseRule):
    """Manifest fields or a root readme hold markup that runs script where the
    package's page is rendered (module docstring)."""

    id = "npm.manifest.markup"
    version = 3
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Script markup in the package's manifest or readme"

    def evaluate_artifact(
        self, snapshot: VersionSnapshot, files: Mapping[str, bytes]
    ) -> Sequence[Finding]:
        evidence: dict[str, Evidence] = {}
        for source, manifest in (("package.json", _packed(files)), ("registry", snapshot.manifest)):
            for field in LINK_FIELDS:
                for path, url in _links(field, manifest.get(field)):
                    if script_url(url) and path not in evidence:
                        evidence[path] = Evidence(
                            kind=EvidenceKind.MANIFEST_FIELD,
                            path=f"{source}:{path}",
                            after=snippet(url),
                        )
            for field in TEXT_FIELDS:
                for path, text in _texts(field, manifest.get(field)):
                    found = markup(without_code(text) if field == "readme" else text)
                    if found is not None and path not in evidence:
                        evidence[path] = Evidence(
                            kind=EvidenceKind.MANIFEST_FIELD,
                            path=f"{source}:{path}",
                            after=snippet(_around(text, found)),
                        )
        for path in sorted(files):
            if "/" in path or not README.fullmatch(path):
                continue
            text = files[path][:MAX_TEXT_CHARS].decode("utf-8", "replace")
            if not _MARKUP_GATE.search(text):
                continue
            page = README_HTML.fullmatch(path) is not None
            read = text if page else without_code(text)
            own = None if page else snapshot.ref.name
            if (found := markup(read, readme=True, package=own)) is not None:
                line = text.count("\n", 0, found.start()) + 1
                evidence[path] = Evidence(
                    kind=EvidenceKind.FILE_SPAN,
                    path=path,
                    line_start=line,
                    line_end=line,
                    snippet=_around(text, found),
                )
        if not evidence:
            return ()
        shown = list(evidence.values())
        return (
            self.finding(
                "The package's manifest or readme holds markup that runs script where it is "
                "rendered as a page (a `javascript:` link, a `<script>` element, an event "
                "handler such as `onerror=`, an `<iframe srcdoc>`), in "
                + ", ".join(f"`{e.path}`" for e in shown[:MAX_SHOWN])
                + (f" and {len(shown) - MAX_SHOWN} more" if len(shown) > MAX_SHOWN else "")
                + ". A package's metadata has no use for it: it probes or attacks the site "
                "that shows the package (the registry's website, a mirror, a dependency "
                "dashboard).",
                *shown[:MAX_SHOWN],
            ),
        )


def escapes(name: str) -> bool:
    """Whether a tar member's path is absolute (`/x`, `C:x`, `\\\\x`) or has a `..` segment,
    `/` or `\\` separated (Windows extractors split on both)."""
    path = name.replace("\\", "/")
    if path.startswith("/") or re.match(r"[A-Za-z]:", path):
        return True
    return ".." in path.split("/")


class PathTraversal(BaseRule):
    """A tar member's path leaves the directory the tarball is unpacked into (module
    docstring)."""

    id = "npm.artifact.path-traversal"
    severity = Severity.HIGH
    weight = 5.0
    title = "Tarball member whose path escapes the package directory"

    def evaluate_artifact(
        self, snapshot: VersionSnapshot, files: Mapping[str, bytes]
    ) -> Sequence[Finding]:
        names = sorted(
            {
                entry.path
                for entry in getattr(files, "skipped", ())
                if entry.reason == "unsafe path" and escapes(entry.path)
            }
        )
        if not names:
            return ()
        return (
            self.finding(
                f"The tarball has {len(names)} member(s) whose path (PAX headers applied) is "
                "absolute or climbs out of the package with `..`: an extractor that honours it "
                "writes outside the directory it unpacks into. `npm pack` never writes such a "
                "path. Kitsunox does not extract them.",
                *(
                    Evidence(kind=EvidenceKind.METADATA, path="tarball", snippet=name[:300])
                    for name in names[:MAX_SHOWN]
                ),
            ),
        )


RULES: Final = (ManifestMarkup(), PathTraversal())
