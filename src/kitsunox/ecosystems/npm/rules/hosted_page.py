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

MEDIUM, weight 3, one finding per version. The harm is to whoever opens the page, not to
whoever installs it; the explanation says so.
"""

from __future__ import annotations

import ipaddress
import itertools
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity, VersionSnapshot
from kitsunox.core.rules import BaseRule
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
# A navigation whose value follows the match (`_head` reads it).
NAV_SITE: Final = re.compile(
    r"\blocation\s*\.\s*(?:replace|assign)\s*\(\s*"
    r"|\blocation\s*\.\s*href\s*=(?!=)\s*"
    r"|\b(?:window|document|top|self|parent)\s*\.\s*location\s*=(?!=)\s*"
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
    (or an address). None otherwise, or when the host is built (`${...}`)."""
    match = URL_HOST.match(head)
    if match is None or "$" in match.group(1) or "{" in match.group(1):
        return None
    host = match.group(1).strip("[]").rstrip(".").lower()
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
MODULE_EXPORTS: Final = re.compile(
    r"(?<![\w$.])export\s*(?:default\b|\{|\*|const\b|let\b|var\b|function\b|class\b|async\b)"
    r"|\bmodule\s*\.\s*exports\b|(?<![\w$.])exports\s*\.\s*[\w$]+\s*=(?!=)"
)


def navigation(path: str, text: str, values: Values | None = None) -> Shape | None:
    """The first navigation in `text` to an external URL (module docstring). A JavaScript
    file that exports something is a library, whose navigation runs when an application
    calls it: not this shape (v3)."""
    if not path.lower().endswith(_PAGE) and MODULE_EXPORTS.search(text):
        return None
    values = values if values is not None else Values(text)
    for site in NAV_SITE.finditer(text):
        head = values.head(site.end())
        host = external_host(head.text) if head is not None else None
        if head is None or host is None:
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
        if host is not None:
            meta = (_evidence(path, text, tag.start(), tag.end()),)
            return Shape(f"sends the visitor to `{host}` (a meta refresh)", meta)
    return None


def external_send(text: str, values: Values | None = None) -> tuple[re.Match[str], str] | None:
    """The first step in `text` that sends data off the page's host: a service that takes it
    elsewhere (`SEND_SERVICES`), a form `action`, or a `fetch`/`$.post`/`$.ajax`/
    `axios.post`/`sendBeacon`/`XMLHttpRequest` POST/`.action =` whose URL is an external
    literal (or a variable holding one, `value_head`); with what it sends to."""
    if service := SEND_SERVICES.search(text):
        return service, service.group(0)
    for action in FORM_ACTION.finditer(text):
        if host := external_host(text[action.end() : action.end() + HEAD_CHARS]):
            return action, host
    values = values if values is not None else Values(text)
    for call in SEND_CALLS.finditer(text):
        head = values.head(call.end())
        if head is not None and (host := external_host(head.text)):
            return call, host
    return None


def credential_form(path: str, text: str, values: Values | None = None) -> Shape | None:
    """A password field and a step that sends what is typed off the page's host, in one
    file."""
    password = PASSWORD.search(text)
    sends = external_send(text, values) if password is not None else None
    if password is None or sends is None:
        return None
    step, to = sends
    evidence = (
        _evidence(path, text, password.start(), password.end()),
        _evidence(path, text, step.start(), step.end()),
    )
    return Shape(f"has a password field and sends what is typed to `{to}`", evidence)


def page_writer(path: str, text: str, values: Values | None = None) -> Shape | None:
    """A `document.write` of a whole HTML page (a literal, or a variable holding one)."""
    values = values if values is not None else Values(text)
    for site in DOC_WRITE.finditer(text):
        head = values.head(site.end())
        if head is not None and WHOLE_PAGE.match(head.text):
            evidence = (_evidence(path, text, site.start(), site.end()),)
            return Shape("writes a whole HTML page with `document.write`", evidence)
    return None


SHAPES: Final = (navigation, credential_form, page_writer)


def hosted_page(path: str, text: str) -> tuple[Shape, ...]:
    """Version 2's shapes found in one HTML or JavaScript file's text (its declarations
    indexed once for all of them, `Values`)."""
    values = Values(text)
    return tuple(shape for find in SHAPES if (shape := find(path, text, values)) is not None)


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
    version = 3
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
            content = files[path]
            if (
                not path.lower().endswith(_SCRIPT)
                or len(content) > MAX_SHAPE_BYTES
                or non_executing(path)
            ):
                continue
            shapes = hosted_page(path, content.decode("utf-8", "replace"))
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
