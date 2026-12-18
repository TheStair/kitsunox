"""`code.folded-indicator` (step 4 W5) on inert snippets: parsed, never run. Hosts are
`example.invalid`, TEST-NET or IANA special-purpose addresses; service names are text only."""

import pytest

from kitsunox.core.models import PackageVersionRef, PublishInfo, Severity, VersionSnapshot
from kitsunox.core.scoring import GENERIC_LOW, WEAK_ALONE
from kitsunox.lang.javascript import FoldedString, analyse_source
from kitsunox.rules.folded import FoldedIndicator, indicators
from kitsunox.stages.ast import CapabilityCache, CodeChange, code_change
from kitsunox.stages.code import CODE_RULES

CACHE = CapabilityCache(None)
SNAP = VersionSnapshot(
    ref=PackageVersionRef(ecosystem="npm", name="kx", version="1.0.1"),
    publish=PublishInfo(),
    manifest={},
)
UUID = "0b5c3c1e-1111-4222-8333-444455556666"
# 192.0.0.9 is IANA's Port Control Protocol anycast address: global, but no server of anyone's.
IP = "192.0.0.9"


def change(new: dict[str, bytes], base: dict[str, bytes] | None) -> CodeChange:
    return code_change(SNAP, new, base, CACHE, None, "1.0.0" if base else None)


def found(source: str) -> list[tuple[str, str]]:
    result = analyse_source(source.encode(), "javascript")
    return [hit for f in result.folded_strings for hit in indicators(f)]


@pytest.mark.parametrize(
    ("source", "hit"),
    [
        ('require("child_" + "process")', ("child_process", "child_process")),
        ('require("node:child_" + "process")', ("child_process", "node:child_process")),
        ('require("\\x63hild_process")', ("child_process", "child_process")),
        ('require(["child", "process"].join("_"))', ("child_process", "child_process")),
        ('require(atob("Y2hpbGRfcHJvY2Vzcw=="))', ("child_process", "child_process")),
        (
            f'fetch(["https://webhook", "site/{UUID}"].join("."))',
            ("static.exfil-endpoint", "webhook.site"),
        ),
        # A service named in pieces is no notifier written plainly: the file collecting
        # nothing doesn't lower it (`FILE_CONTEXT_NOTES`).
        ('fetch("https://webhook\\x2esite/x")', ("static.exfil-endpoint", "webhook.site")),
        (
            'const t = "api.tele" + "gram.org/bot"; f("https://" + t + token)',
            ("static.exfil-endpoint", "api.telegram.org/bot"),
        ),
        (
            f'const H = "{IP}"; fetch("http://" + H + ":8080/x")',
            ("static.hardcoded-ip", f"http://{IP}:8080"),
        ),
        (f'fetch("http:\\/\\/{IP}\\/x")', ("static.hardcoded-ip", f"http://{IP}")),
        ('read(home + "/" + [".np", "mrc"].join(""))', ("static.sensitive-path", ".npmrc")),
        (
            'post("https://discord.com/api/web" + "hooks/123/abc")',
            ("static.webhook-placeholder", "discord.com/api/webhooks/1"),
        ),
    ],
)
def test_indicators(source: str, hit: tuple[str, str]) -> None:
    assert hit in found(source)


@pytest.mark.parametrize(
    "source",
    [
        'require("child_process")',  # written plainly: Stage 2 sees it
        f'fetch("https://webhook.site/{UUID}" + "?x=1")',  # the endpoint is in one literal
        'fetch("http://" + "203.0.113.9" + "/x")',  # TEST-NET: not a public address
        'fetch("http://" + "1.2.3.4" + "/x")',  # an example address: Stage 2 lowers it
        'fetch("http://" + host + "/x")',  # nothing to fold
        'x("child_" + "processor")',  # not the module's name
        'fetch("https://x" + ".ngrok.io")',  # a placeholder label: Stage 2 lowers it
    ],
)
def test_no_indicator(source: str) -> None:
    assert found(source) == []


def test_indicator_is_hidden_only_when_no_literal_holds_it() -> None:
    folded = FoldedString(value="child_process", line=1, snippet="", verbatim=((0, 13),))
    assert list(indicators(folded)) == []
    split = folded.model_copy(update={"verbatim": ((0, 6), (6, 13))})
    assert list(indicators(split)) == [("child_process", "child_process")]


def test_new_package_fires_medium() -> None:
    tree = {"index.js": b'const cp = require(["child", "process"].join("_"));\ncp.exec(c);\n'}
    (finding,) = FoldedIndicator().evaluate_code(change(tree, None))
    assert finding.rule_id == "code.folded-indicator"
    assert finding.severity is Severity.MEDIUM
    assert finding.weight == 3.0
    assert "`child_process`" in finding.explanation
    (evidence,) = finding.evidence
    assert evidence.path == "index.js"
    assert evidence.line_start == 1
    assert evidence.snippet is not None and "[child_process]" in evidence.snippet
    assert "'child_process'" in evidence.snippet


def test_update_fires_only_for_a_new_indicator() -> None:
    base = {"index.js": b'require("child_" + "process")'}
    same = {"index.js": b'// v2\nrequire(["child", "process"].join("_"))'}
    assert FoldedIndicator().evaluate_code(change(same, base)) == ()
    more = {"index.js": base["index.js"] + f'\nfetch("http://" + "{IP}/x")'.encode()}
    (finding,) = FoldedIndicator().evaluate_code(change(more, base))
    assert f"`http://{IP}`" in finding.explanation
    assert "child_process" not in finding.explanation


def test_explanation_lists_at_most_three() -> None:
    lines = [f'fetch("http://" + "192.0.0.{i}/x");' for i in (9, 10)]
    lines += ['require("child_" + "process");', 'read([".np", "mrc"].join(""));']
    (finding,) = FoldedIndicator().evaluate_code(change({"a.js": "\n".join(lines).encode()}, None))
    assert "and 1 more" in finding.explanation
    assert len(finding.evidence) == 3


def test_a_minified_bundle_gives_nothing() -> None:
    """The shapes bundlers and minifiers write: line-wrapped string concatenation, escapes,
    `join` and `fromCharCode` on variables, templates over parameters, URLs built from
    configuration; none of them assembles a flagged string from constants."""
    bundle = (
        b'!function(e,t){"use strict";var n="Expected "+"a function",r="\\u00e9\\n\\t";'
        b'const o="https://api.example.invalid/",i=o+"v1/"+"users",a=["a","b","c"].join(",");'
        b'function s(e){return String.fromCharCode(e)+t.join("")}'
        b"const u=`${o}items?q=`,c=e=>`${u}${e}`;"
        b'const l="Content-"+"Type",d="application/"+"json",p=l+": "+d;'
        b'var f=e.env||{},h="__webpack_"+"require__";'
        b'const m="data:image/png;base64,"+"iVBORw0KGgo=";'
        b'const g="http://localhost:"+3e3,y="http://127.0.0.1:"+8080;'
        b"module.exports={n:n,r:r,i:i,a:a,s:s,c:c,p:p,f:f,h:h,m:m,g:g,y:y}"
        b"}(this,[]);"
    )
    tree = {"dist/index.min.js": bundle}
    assert FoldedIndicator().evaluate_code(change(tree, None)) == ()
    assert analyse_source(bundle, "javascript").folded_strings  # it does fold, harmlessly


def test_registered_and_scored_as_a_medium_signal() -> None:
    assert "code.folded-indicator" in {rule.id for rule in CODE_RULES}
    assert "code.folded-indicator" not in GENERIC_LOW
    assert "code.folded-indicator" not in WEAK_ALONE
