"""Stage 2 artifact rule (npm): a tiny package whose loaded or installed code calls a host named
by a random id, the out-of-band callback canary of a probe.

Dependency-confusion and SSRF probes publish a package under a name some company uses
internally and make it "phone home" when it is installed or imported. The host they call is a
callback service that names each test by a random id in the first DNS label
(`<id>.oast.fun`, `<id>.oastify.com`, and private ones such as a bug-bounty programme's own
`<id>.ssrf-check.<company>`): the request itself is the result. `static.exfil-endpoint` knows
the public services by name; a private canary domain is unknown to it.
`selectlist-polyfill-lite` 1.0.0-1.0.2 and `hissakdx-wix-ssr-callback-canary` 1.0.0-1.0.2
(2026-10-29/30, npm took all six down) were two-file packages whose `index.js` fetched such a
host at import, nothing else; none was reported (round 11 gap analysis, cluster C1).

The rule fires on a version of at most `MAX_FILES` files (a probe ships its callback and
little else; a library that names a callback host in its tests or docs is bigger, and only
loaded files are read anyway) when a file that loading or installing the package runs
(`load_sources`, `install_sources`) or an install hook's command line holds a host whose first
label is a random id (`CANARY_HOST`: 20-64 letters and digits, at least two of each) as a URL,
a whole quoted host, or a lookup command's argument, and that code uses the network
(`NETWORK_USE`). Hosts `static.exfil-endpoint` already reports (the public OAST services)
are left to it.

MEDIUM, weight 3. A canary that only sends "it ran" is a marker-only probe; one that also
sends the user, host name or files is malicious. The finding says which host and where; the
reviewer decides which. Measured in `docs/proposals/gap-fixes-round11-N2.md` (P7). Since v2
(step 4 W13f) the call must run at load or install (`CanaryCallback`).
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity, VersionSnapshot
from kitsunox.core.rules import BaseRule
from kitsunox.ecosystems.npm.entry import load_sources
from kitsunox.ecosystems.npm.install import install_commands, install_sources
from kitsunox.lang.javascript import in_comment, language_for, network_at_load
from kitsunox.rules.static import ExfilEndpoint

MAX_FILES: Final = 6
MAX_EVIDENCE: Final = 3
SNIPPET_RADIUS: Final = 80
# A host whose first label is 20-64 letters and digits, with at least two of each (a random
# id, not a word or a number), under a domain of two or more labels ending in letters.
_HOST: Final = (
    r"(?P<host>(?P<label>(?=(?:[a-z]*[0-9]){2})(?=(?:[0-9]*[a-z]){2})[a-z0-9]{20,64})"
    r"\.(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24})"
)
# Written as a URL (`https://<id>.x.y/...`), as a whole quoted host (`hostname: '<id>.x.y'`), or
# as the argument of a lookup or download command (`nslookup <id>.x.y`, `curl <id>.x.y`).
CANARY_HOST: Final = re.compile(
    r"(?:(?:https?|wss?)://(?:[^/@\s\"'`]*@)?" + _HOST + r"(?![\w-])"
    r"|(?P<q>[\"'`])"
    + _HOST.replace("?P<host>", "?P<qhost>").replace("?P<label>", "?P<qlabel>")
    + r"(?=[\"'`/:])"
    r"|\b(?:nslookup|dig|host|ping|curl|wget)\s+(?:-{1,2}[\w-]+\s+)*"
    + _HOST.replace("?P<host>", "?P<chost>").replace("?P<label>", "?P<clabel>")
    + r"(?![\w-]))",
    re.IGNORECASE,
)
# The code (or command) uses the network: a fetch, an HTTP/DNS/socket module (`dns/promises`
# too, since v4), a browser request API, a download or lookup command.
NETWORK_USE: Final = re.compile(
    r"(?<![\w$.])fetch\s*\(|\bXMLHttpRequest\b|\bsendBeacon\s*\(|\baxios\b|\bnew\s+WebSocket\b"
    r"|(?:require\s*\(\s*|import\s*\(\s*|\bfrom\s+)[\"'`](?:node:)?(?:https?|http2|net|tls|dns|dgram)"
    r"(?:/promises)?[\"'`]"
    r"|\b(?:curl|wget|nslookup|dig|Invoke-WebRequest|Invoke-RestMethod)\b",
)


# A quoted file name with a content hash (`'5f3e...9a4b.worker.js'`) has the shape of a host;
# its last label is a file extension, never a top-level domain we need.
FILE_SUFFIXES: Final = frozenset(
    {
        "js", "mjs", "cjs", "ts", "mts", "cts", "jsx", "tsx", "json", "css", "map", "html", "htm",
        "txt", "md", "png", "jpg", "jpeg", "gif", "svg", "webp", "wasm", "node", "gz", "tgz",
        "zip", "lock", "yml", "yaml", "sh", "py", "woff", "woff2", "ttf", "chunk", "bundle",
    }
)  # fmt: skip


def canary_hosts(text: str) -> list[re.Match[str]]:
    """The callback-canary hosts `text` names (`CANARY_HOST`), without the public OAST hosts
    `static.exfil-endpoint` reports and file names (`FILE_SUFFIXES`)."""
    found = []
    for match in CANARY_HOST.finditer(text):
        host = _host(match)
        if host.rsplit(".", 1)[-1] in FILE_SUFFIXES or ExfilEndpoint.pattern.search(host):
            continue
        found.append(match)
    return found


def _host(match: re.Match[str]) -> str:
    return str(match.group("host") or match.group("qhost") or match.group("chost")).lower()


class CanaryCallback(BaseRule):
    """A tiny package's loaded or installed code calls a random-id callback host (module
    docstring).

    v2 (step 4 W13f, 2026-12-19): in JavaScript the call must run when the file is loaded or
    run (`lang.javascript.network_at_load`: a network call, or a command that reaches the
    network, that `lang.at_load` finds running at load), and the host must not sit in a
    comment. A probe phones home on import or install; an SDK's host is called inside a
    function the user calls. `magpie-blueregion` 0.1.1/0.1.2 and `magpie-volcano-gateway`
    0.1.3/0.2.0 keep a Volcano Engine API gateway host (`<id>.apigateway-cn-beijing.
    volceapi.com`) as a constant; `@messagebird/sdk` names a SIP trunk host in a doc comment.
    Hook command lines and shell scripts run at install, as before. Known limit: a call that
    runs at load only through another file's call to one of this file's functions is not
    seen.

    v3 (step 4 review fixes): `network_at_load` also follows a local name for a network
    function (`const g = https.get; g(u)`, `const { get } = require("https")`) and a method
    called at load (`const o = { run() { fetch(u) } }; o.run()`); v2 missed both, so a probe
    could hide its load-time call behind one assignment.

    v4 (ultrareview of #7, 2026-12-23): v2-v3 knew network calls only by a list of names, so
    several of the modules `NETWORK_USE` accepts had calls that counted as none: a plain
    `dns.resolve` (and `resolveMx`, `resolveSrv`, `reverse`, a `Resolver`'s), a `dgram`
    socket's `createSocket(...).send(...)`, an ES-imported `get`. `network_at_load` now also
    counts a DNS query on something named like DNS and any call into a network module the file
    binds or requires (`lang.at_load._module_names`), except configuration and servers
    (`NOT_NETWORK`: `createServer`, `setDefaultResultOrder`, `isIP`, ...). `NETWORK_USE`
    accepts `dns/promises` (`"dns/promises"` matched no module before). An SDK whose calls
    sit in functions the user calls still gives nothing.

    v5 (2026-12-23, re-review of the ultrareview of #7): a call of what a call handed a network
    function returns counts (`lang.at_load._wraps`): `util.promisify(dns.resolveTxt)(h)`,
    `const q = promisify(dns.lookup); q(h)`. v4 read the outer call's callee only by name or
    member, so a DNS probe written in Node's usual promise idiom was no network call.

    v6 (fix loop F2, 2026-12-24, U9-9): `network_at_load` keeps what each name is bound to as
    the readings its readers need (a module reference's text, or whether it names an HTTP
    client or DNS; `lang.at_load._Bindings`), not every value's text: 2,000 nested functions
    (45 KB) held 45 M characters. A value over `MAX_VALUE_TEXT` (4 KiB) is searched for those
    words in the file's bytes instead (ASCII case and word rules, where the text's search used
    Unicode's); nothing else changes.

    v7 (fix loop F3, 2026-12-24): a JavaScript file nested deeper than the queries follow
    (`lang.cursor.MAX_QUERY_DEPTH`) counts as reaching the network at load, as a file too
    large to parse does (U9-1: v2-v6 read it as the stand-in tree, so a long `"a"+"a"+...`
    chain hid the call); and a method's object is read as every value its name is bound to,
    through names, and as its own name (U9-2: `let https = null; try { https =
    require("https") } catch {}` or `const lib = require("https"); const https = lib` then
    `https.get(...)` was no network call in v3-v6, `lang.at_load._Bindings`).

    v8 (review round 1 of the fix loop, extractor v27): a name keeps a client's value bound
    past its first eight (`d = 0` eight times, then `d = require("https")`), is read through
    names up to 64 deep (`a5 = a4`), and past either cap reads as any client; a function
    handed on by name (`setTimeout(beacon, 0)`, `.then(beacon)`) runs when the call it is
    given runs, as an inline one did.

    v9 (review round 2 of the fix loop, extractor v28): a value past a name's first eight is
    tested by the client words found once in the file, not read (a 200 KB `d=d=...` chain took
    18 s), and a name past the cap of name values reads as any client; a function assigned to
    a member or a class field runs when a method call of that name does; where a function's
    name is handed on is found per name (`lang.at_load._Mentions`).

    v10 (review round 3 of the fix loop, extractor v29): outside a page no call is read as
    only wrapping the function it is given (Node's `net.connect(port, host, cb)` and
    `tls.connect` run `cb`; a file's own `lazy`, `inject` or `q.freeze` may), and a name beside
    non-ASCII white space (U+00A0, U+FEFF, U+2028) is still handed on (`lang.at_load`)."""

    id = "npm.canary-callback"
    version = 10
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Tiny package that calls a random-id callback host (a probe's canary)"

    def evaluate_artifact(
        self, snapshot: VersionSnapshot, files: Mapping[str, bytes]
    ) -> Sequence[Finding]:
        if not files or len(files) > MAX_FILES:
            return ()
        sources = {**load_sources(files), **install_sources(files)}
        texts = {path: data.decode("utf-8", "replace") for path, data in sorted(sources.items())}
        for hook, command in sorted(install_commands(files).items()):
            texts[f"package.json:scripts.{hook}"] = command
        hits: list[tuple[str, int, str, str]] = []
        for path, text in texts.items():
            if not NETWORK_USE.search(text):
                continue
            language = language_for(path) if path in sources else None
            data = sources.get(path, b"")
            if language is not None and not network_at_load(data, language):
                continue  # v2: no network call runs when the file is loaded or run
            for match in canary_hosts(text):
                if language is not None and in_comment(
                    data, language, len(text[: match.start()].encode("utf-8"))
                ):
                    continue  # v2: a host in a comment is called by nothing
                line = text.count("\n", 0, match.start()) + 1
                start = max(0, match.start() - SNIPPET_RADIUS)
                snippet = " ".join(text[start : match.end() + SNIPPET_RADIUS].split())
                hits.append((path, line, snippet, _host(match)))
                break
        if not hits:
            return ()
        hosts = sorted({host for *_, host in hits})
        where = ", ".join(f"`{path}`" for path, *_ in hits)
        return (
            self.finding(
                f"This {len(files)}-file package calls "
                + ", ".join(f"`{h}`" for h in hosts[:MAX_EVIDENCE])
                + f" from code that loading or installing it runs ({where}): a host named by a "
                "random id, the callback canary that dependency-confusion and SSRF probes use "
                "to learn that their package ran. A marker-only callback is a research "
                "probe; one that also sends the user, host name or files is malicious.",
                *(
                    Evidence(
                        kind=EvidenceKind.MANIFEST_FIELD
                        if path.startswith("package.json:")
                        else EvidenceKind.FILE_SPAN,
                        path=path,
                        line_start=None if path.startswith("package.json:") else line,
                        line_end=None if path.startswith("package.json:") else line,
                        snippet=snippet[:300],
                    )
                    for path, line, snippet, _ in hits[:MAX_EVIDENCE]
                ),
            ),
        )


RULES: Final = (CanaryCallback(),)
