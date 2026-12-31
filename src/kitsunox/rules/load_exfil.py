"""Stage 3 rule over secrets sent to the network when the package loads (step 4 W20d).

`lang.taint.exfils` follows, through one file, the value of the whole environment
(`process.env` as a value), of an environment variable with a secret-like name
(`NPM_TOKEN`, `AWS_SECRET_ACCESS_KEY`), of a read of the machine's identity (`os.hostname()`,
`os.userInfo()`, `os.networkInterfaces()`) and of a file read whose path may name a
credential store, to a call that reaches the network (`fetch`, `axios.post`,
`https.request`, `dns.lookup`, a request's `write`/`end`, a socket's `send`).
`code.load-exfil` reports such a flow when the network call runs as the package loads, in a
file the version's load code reads (`Profile.load`) or its install code runs
(`Profile.install`): the user only has to `require` it.

Reading a secret and sending something are both common; the flow from one to the other at
load is not. A telemetry SDK sending `process.env.NODE_ENV` has no source (`NODE_ENV` is not
a secret-like name), and a client sending `process.env.API_KEY` from a function the caller
invokes does not run at load. A file read counts only when Stage 2's own credential-store
pattern (`static.sensitive-path`) matches what is read.

MEDIUM, weight 3; HIGH, weight 5, when the call sends to a destination Stage 2 rates at
MEDIUM or above as a literal IP (`static.hardcoded-ip`), an OAST or exfiltration endpoint
(`static.exfil-endpoint`) or a webhook (`static.webhook-placeholder`). Ecosystem-agnostic.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity
from kitsunox.core.rules import BaseRule
from kitsunox.lang.taint import UNKNOWN_OPTIONS
from kitsunox.rules.static import ExfilEndpoint, HardcodedIp, SensitivePath, WebhookPlaceholder
from kitsunox.stages.ast import CodeChange, PathExfil, Profile

MAX_SHOWN: Final = 2
HIGH_WEIGHT: Final = 5.0
DESTINATION_RULES: Final = (HardcodedIp(), ExfilEndpoint(), WebhookPlaceholder())
_RANK: Final = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2}


def key(item: PathExfil) -> tuple[str, str, str]:
    """What tells two flows apart across versions: the source, the sink and its code."""
    return item.flow.source, item.flow.sink, item.flow.snippet


def counted(item: PathExfil) -> bool:
    """A flow this rule reads: any source but a file read, which must name a credential store
    by Stage 2's pattern (`lang.taint` only asks for a loose word)."""
    if item.flow.source != "file":
        return True
    return SensitivePath.pattern.search(item.flow.source_snippet) is not None


def destination(item: PathExfil) -> str | None:
    """The Stage 2 rule that rates where the flow sends at MEDIUM or above (a literal IP, an
    OAST or exfiltration endpoint, a webhook), or None."""
    for text in (item.flow.destination, item.flow.snippet):
        for rule in DESTINATION_RULES:
            if any(_RANK[m.severity] >= 1 for m in rule.evaluate_text(text)):
                return rule.id
    return None


# Own-vendor keys (v2, fix loop F3, K-7). The words of a variable name that say what a
# secret is, not whose: `OPENAI_API_KEY` names the vendor `openai`.
_GENERIC_WORDS: Final = frozenset(
    {"API", "APIKEY", "KEY", "KEYS", "TOKEN", "TOKENS", "SECRET", "SECRETS", "ACCESS", "AUTH",
     "OAUTH", "PRIVATE", "CLIENT", "ID", "APP", "PASSWORD", "PASSWD", "PASS", "COOKIE", "ADMIN",
     "USER", "SERVICE", "BEARER", "REFRESH", "SESSION", "PAT", "PERSONAL", "CREDENTIAL",
     "CREDENTIALS", "ACCOUNT", "PROJECT", "ORG", "ENV", "PROD", "DEV", "TEST", "LIVE",
     "SANDBOX", "BASE", "URL", "HOST", "SERVER", "MCP", "SDK", "SIGNING", "ENCRYPTION",
     "MASTER", "ROOT", "LICENSE", "WEBHOOK", "NEXT", "VITE", "REACT", "NUXT", "EXPO", "MY",
     "DEFAULT", "GLOBAL", "LOCAL", "REMOTE", "V1", "V2", "V3"}
)  # fmt: skip
# Vendors never taken as the key's own: their tokens publish packages or push to repositories
# (a worm sends a stolen `NPM_TOKEN` or `GITHUB_TOKEN` to npm's and GitHub's own APIs), or
# their hosts serve what anyone puts there (buckets, pages, workers, apps, webhooks), so a
# secret sent to them may be sent to the attacker.
NEVER_OWN: Final = frozenset(
    {"npm", "npmjs", "yarn", "yarnpkg", "pnpm", "github", "gh", "githubusercontent", "gitlab",
     "bitbucket", "gitea", "codeberg", "pypi", "docker", "aws", "amazon", "amazonaws",
     "cloudfront", "azure", "microsoft", "windows", "azurewebsites", "google", "googleapis",
     "gcp", "gcloud", "firebase", "firebaseio", "firebaseapp", "web", "appspot", "cloudflare",
     "workers", "pages", "r2", "vercel", "netlify", "heroku", "herokuapp", "render",
     "onrender", "railway", "fly", "deno", "supabase", "glitch", "replit", "repl",
     "digitalocean", "ngrok", "discord", "telegram", "slack", "pastebin", "webhook",
     "pipedream", "requestbin"}
)  # fmt: skip
# Vendors whose API host is not named by the word their variables use.
VENDOR_HOSTS: Final = {
    "gemini": ("generativelanguage.googleapis.com",),
    "claude": ("api.anthropic.com",),
    "hf": ("huggingface.co",),
    "datadog": ("datadoghq.com", "datadoghq.eu"),
    "dd": ("datadoghq.com", "datadoghq.eu"),
}
_URL_HOST: Final = re.compile(
    r"[\s\"'`(]*(?:https?|wss?)://([A-Za-z0-9.-]+)(?::\d+)?(?=[/?#\"'`]|\s*$)"
)
_FIELD_HOST: Final = re.compile(r"\bhost(?:name)?\s*:\s*[\"'`]([A-Za-z0-9.-]+)[\"'`]")
_SECOND_LEVEL: Final = frozenset({"co", "com", "net", "org", "gov", "ac", "edu", "ne", "or"})
_NO_URL_SINKS: Final = frozenset({"write", "end", "send"})  # told data, not where it goes


def host(item: PathExfil) -> str | None:
    """The host a flow's network call is told, when its first argument names exactly one: a
    URL at its start (`"https://api.x.com/v1"`, a template starting so) or one `host`/
    `hostname` field (`https.request({ hostname: "api.x.com" })`); else None. Since v3 a
    later options object that may redirect the call (Node merges `https.request(url, {
    hostname })` over the URL) starts the destination, so its host field is the one read.
    Since v4 (review round 2 of the fix loop) that start is `lang.taint._redirecting`'s
    summary of the options' own keys, read alone: `{ ... }` (an agent, a resolver, a proxy,
    a spread, a computed key, options built by a call, held in a `let` or a mutated name)
    names no host, and a spread in a nested `headers` object, or in `fetch`'s options, no
    longer counts."""
    if item.flow.sink in _NO_URL_SINKS:
        return None
    text = item.flow.destination
    if text.lstrip().startswith("{"):
        head = text[: text.find("}") + 1]
        if UNKNOWN_OPTIONS in head:
            return None
        fields = {m.group(1).lower().strip(".") for m in _FIELD_HOST.finditer(head)}
        return fields.pop() if len(fields) == 1 else None
    if (match := _URL_HOST.match(text)) is not None:
        return match.group(1).lower().strip(".")
    return None


def _registrable(host_name: str) -> str | None:
    """The label a host's owner registered (`api.openai.com` -> `openai`, `x.co.uk` -> `x`),
    approximately: no public-suffix list; None for an address or a one-label name."""
    labels = [label for label in host_name.split(".") if label]
    if len(labels) < 2 or all(label.isdigit() for label in labels):
        return None
    if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL and len(labels[-1]) == 2:
        return labels[-3]
    return labels[-2]


def own_vendor(item: PathExfil) -> bool:
    """Whether a flow sends one environment variable to the vendor it is named for (v2, K-7):
    a client sending its own API key to its own service (`OPENAI_API_KEY` to
    `api.openai.com`, `FLYING_FREE_TOKEN` to `flying-free.app`). The variable's vendor words
    (its `_`-separated words that are not `_GENERIC_WORDS`, each and run together) must equal
    the label the host's owner registered, or the host must be one of `VENDOR_HOSTS`' for a
    word; never a vendor in `NEVER_OWN`, never for the whole environment, an identity read or
    a credential file, and never when the host is unknown."""
    if not item.flow.source.startswith("env:") or (where := host(item)) is None:
        return False
    words = [w.lower() for w in re.split(r"[^A-Za-z0-9]+", item.flow.source[4:]) if w]
    vendor = [w for w in words if w.upper() not in _GENERIC_WORDS]
    for word in vendor:
        if any(where == h or where.endswith("." + h) for h in VENDOR_HOSTS.get(word, ())):
            return True
    if not vendor or any(w in NEVER_OWN for w in vendor):
        return False
    label = _registrable(where)
    if label is None or label in NEVER_OWN:
        return False
    names = {w for w in vendor if len(w) >= 3}
    names |= {
        "".join(vendor[i:j]) for i in range(len(vendor)) for j in range(i + 2, len(vendor) + 1)
    }
    return label.replace("-", "") in names


def _running(change: CodeChange) -> list[PathExfil]:
    profiles: list[Profile] = [p for p in (change.load, change.install) if p is not None]
    seen: set[tuple[str, int, str]] = set()
    out: list[PathExfil] = []
    for profile in profiles:
        for item in profile.exfils:
            mark = (item.path, item.flow.line, item.flow.source)
            if item.flow.at_load and mark not in seen and counted(item):
                seen.add(mark)
                out.append(item)
    return out


class LoadExfil(BaseRule):
    """A secret reaches the network at load (module docstring). New packages count; on an
    update, only a flow (its source, sink and the sink's code) the previous version's code
    didn't have. MEDIUM, weight 3; HIGH, weight 5, to a literal IP, an OAST endpoint or a
    webhook. Step 4 W20d; measurements in `docs/stages/ast.md`.

    v2 (fix loop F3, 2026-12-24, K-7): a flow that sends one environment variable to the
    vendor it is named for (`own_vendor`: `OPENAI_API_KEY` to `api.openai.com`) is a client
    calling its own service, not counted; a key sent to anyone else, any flow to a
    destination Stage 2 rates (an IP, an OAST endpoint, a webhook), and npm's, git hosts',
    clouds' and hosting platforms' keys (`NEVER_OWN`) still count.

    v3 (review round 1 of the fix loop, 2026-12-24): the host is read from a later options
    object that can override the URL (`https.request(vendorUrl, { hostname: other })`), and
    an options object with `lookup`, an agent, a proxy, a socket path, a connection factory
    or a spread names no host, so none of those is cut as the key's own vendor. A secret that
    reaches the call only as an authorization header (`Exfil.header`; a client calling its
    API, `lang.taint`) counts when Stage 2 rates the destination: `Authorization: "Bearer " +
    NPM_TOKEN` to a literal IP is HIGH. Since then a header object held in a name, spread,
    returned by a helper or built with `Object.assign` and handed to `headers` is a header.

    v4 (review round 2 of the fix loop, extractor v28): an object with an authorization key is
    a header only by its uses, never by its name, and not when one use may send it as a body
    (`const auth = {...}; axios.post(u, auth)`); the options are read by their own keys
    (`host`), so options that are mutated, merged, built by a call, held in a `let` or keyed by
    a computed name are not the vendor's own, while a spread in a nested `headers` object, a
    spread in `fetch`'s options or a keep-alive agent no longer turns the cut off.

    v5 (review round 3 of the fix loop, extractor v29): a header object is a header only
    while no use may send it (a member read, `${auth.Authorization}`, an `Object.assign`
    outside `headers`, a sender the file names `setHeaders`), so a decoy `headers: auth`
    beside a body no longer cuts the flow; `const headers = getHeaders()`, an arrow helper,
    its keys or a log line keep a header. Options are read by the call's own arguments: a
    body (`axios.post(url, data)`) is never options and names no host, a `hostname` counts
    only for Node's `request`/`get` and a socket, and a named or bound callback, a
    `JSON.stringify` body or `agent: false` no longer turns the own-vendor cut off. Callbacks
    of Node's `net.connect`/`tls.connect` and of a file's own `lazy`/`inject` run at load.

    v6 (2026-12-25, extractor v30): a logical or compound assignment to a member of a header
    object (`headers["Content-Type"] ??= v`, `||=`, `&&=`, `+=`) is read like `=`: it sends
    nothing, so the object stays a header. v5 read it as an unknown use, hence a body, and
    `acoe-fireflink-mcp@1.0.0` (DataDog benign: an MCP server sending its own bearer token
    to the base URL its user configures) became MEDIUM. A header object also sent as a body,
    or assigned into one, still is a body. A secret sent to a URL's query parameters' `get`
    is not sent (`url.searchParams.get(...)` is no request), unless the file itself puts a
    client there (`{ searchParams: require("https") }`, `const URLSearchParams = axios`:
    extractor v31).

    v7 (2026-12-31, decision 0058, extractor v37): the machine's identity (host name, user info,
    network interfaces) is followed through a URL object, `https.get(new URL(base + "?h=" +
    os.hostname()))` or a parameter set on one (`url.searchParams.set("h", os.hostname())`).
    """

    id = "code.load-exfil"
    version = 7
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Sends secrets to the network at load"

    def evaluate_code(self, change: CodeChange) -> Sequence[Finding]:
        seen = {key(r) for r in change.before.exfils} if change.before else set()
        found = [
            item
            for item in _running(change)
            if key(item) not in seen
            and (destination(item) is not None or (not item.flow.header and not own_vendor(item)))
        ]
        if not found:
            return ()
        rated = [(item, destination(item)) for item in found]
        rated.sort(key=lambda pair: pair[1] is None)
        high = rated[0][1]
        what = sorted({_what(item.flow.source) for item in found})
        explanation = (
            f"This version's code sends {', '.join(what)} over the network as soon as it is "
            "loaded: requiring the package is enough."
        )
        if high is not None:
            explanation += f" The destination is one `{high}` rates as an exfiltration target."
        return (
            self.finding(
                explanation,
                *(
                    evidence
                    for item, _ in rated[:MAX_SHOWN]
                    for evidence in (
                        Evidence(
                            kind=EvidenceKind.FILE_SPAN,
                            path=item.path,
                            line_start=item.flow.source_line,
                            line_end=item.flow.source_line,
                            snippet=f"[{item.flow.source}] {item.flow.source_snippet}",
                        ),
                        Evidence(
                            kind=EvidenceKind.FILE_SPAN,
                            path=item.path,
                            line_start=item.flow.line,
                            line_end=item.flow.line,
                            snippet=f"[{item.flow.sink}, at load] {item.flow.snippet}",
                        ),
                    )
                ),
                severity=Severity.HIGH if high is not None else None,
                weight=HIGH_WEIGHT if high is not None else None,
            ),
        )


def _what(source: str) -> str:
    if source == "env":
        return "the whole environment"
    if source.startswith("env:"):
        return f"the environment variable `{source.removeprefix('env:')}`"
    if source.startswith("identity:"):
        return f"the machine's identity (`{source.removeprefix('identity:')}`)"
    return "a credential file"


RULES: Final = (LoadExfil(),)
