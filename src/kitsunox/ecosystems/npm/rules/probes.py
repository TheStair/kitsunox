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
  inert `javascript:void(0)`). A Markdown or RST readme's code (fenced
  blocks, indented blocks of four spaces, inline code spans) is left out: documentation shows
  such markup there. Both the registry's metadata (what the website
  renders) and the tarball's `package.json` (the `readme` field only lives there) are read.
- `npm.artifact.path-traversal` (HIGH, weight 5): a tar member whose path, PAX headers
  applied, is absolute or climbs out with `..` (`util.archive.extract_tar_gz` skips such a
  member as an `unsafe path`; this rule reports it). An extractor that honours the path writes
  outside the directory it unpacks into; `npm pack` never writes one.

Both read every version Stage 2 reads (artifact rules), whatever changed.
"""

from __future__ import annotations

import html
import re
from collections.abc import Iterator, Mapping, Sequence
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
# Markup that runs script once rendered as HTML.
_MARKUP: Final = re.compile(
    # a script element with a body: "load <script> tags" names one, runs nothing
    r"<script\b[^>]*>(?=[^<]*[^\s<])[^<]*</script\s*>"
    # a tag with an event handler attribute; `onClick={...}` is JSX, not HTML, and a handler
    # that only changes its own element is a fallback (`onerror="this.style.display='none'"`,
    # `vaporcss`)
    r"|<[a-z][\w-]*\b[^<>]*?[\s/\"']on[a-z]{3,}\s*=\s*(?!\{)"
    r"(?!\"\s*(?:this\.[^\";]*(?:;\s*|(?=\")))+\")(?!'\s*(?:this\.[^';]*(?:;\s*|(?=')))+')"
    r"|<iframe\b[^>]*\bsrcdoc\s*="
    # a link or source that is script, not an inert one (`javascript:void(0)`, `crossbit`)
    r"|\b(?:href|src|action|formaction|xlink:href)\s*=\s*[\"']?\s*(?:javascript|vbscript):"
    r"(?!\s*(?:void\s*\(\s*0\s*\)|void\s+0)?\s*;?\s*[\"'\s>])"
    r"|\]\(\s*(?:javascript|vbscript):(?!\s*(?:void\s*\(\s*0\s*\)|void\s+0)?\s*;?\s*\))",
    re.IGNORECASE,
)
# A script element with a source counts in a manifest field, not in a readme file: a README
# that embeds a project's widget (`<script src="widget.js">`, `@aitherium/awsh`) is a page of
# its own that the registry strips, not a probe.
_SCRIPT_SOURCE: Final = re.compile(r"<script\b[^>]*\bsrc\s*=", re.IGNORECASE)
_MARKUP_GATE: Final = re.compile(r"<script|<iframe|<[a-z][^<>]*\son[a-z]|script:", re.IGNORECASE)
# Code in a Markdown or RST readme: fenced blocks, indented blocks (four spaces or a tab) and
# inline code spans. Documentation shows markup there; npmjs.com escapes it.
_FENCED: Final = re.compile(r"^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?(?:^[ \t]*\1[ \t]*$|\Z)", re.M | re.S)
_INDENTED: Final = re.compile(r"^(?: {4}|\t)[^\n]*$", re.MULTILINE)
_INLINE: Final = re.compile(r"(`+)[^`\n].*?\1")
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
    """`text` with a readme's code blanked (`_FENCED`, `_INDENTED`, `_INLINE`), its lines and
    offsets kept."""

    def blank(match: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", match.group(0))

    return _INLINE.sub(blank, _INDENTED.sub(blank, _FENCED.sub(blank, text)))


def markup(text: str, *, readme: bool = False) -> re.Match[str] | None:
    """The first markup in `text` that runs script once rendered (`_MARKUP`; outside a readme
    file, `_SCRIPT_SOURCE` too)."""
    if not _MARKUP_GATE.search(text):
        return None
    found = [
        m for m in (_MARKUP.search(text), None if readme else _SCRIPT_SOURCE.search(text)) if m
    ]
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
            read = text if README_HTML.fullmatch(path) else without_code(text)
            if (found := markup(read, readme=True)) is not None:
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
