"""Reports: built from correlate.jsonl, ordered by score, byte-stable, and safe to render."""

import json
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from conftest import make_report, report_entry
from kitsunox.core.models import (
    Candidate,
    Change,
    Evidence,
    EvidenceKind,
    Finding,
    PackageVersionRef,
    PublishInfo,
    Severity,
    StageDecision,
    VersionSnapshot,
    Window,
)
from kitsunox.core.run import RunManifest
from kitsunox.core.scoring import GENERIC_LOW, GENERIC_LOW_CAP
from kitsunox.reporting.markdown import (
    code,
    link,
    page_name,
    render_entry,
    render_index,
    strip_controls,
    text,
)
from kitsunox.reporting.publish import publish_report
from kitsunox.reporting.report import (
    Report,
    ReportEntry,
    ScoreTerm,
    build_report,
    score_rule,
    stage_of,
)
from kitsunox.stages.ingest import write_jsonl

T0 = datetime(2026, 10, 28, tzinfo=UTC)


def finding(rule_id: str, severity: Severity, weight: float, **evidence: object) -> Finding:
    return Finding(
        rule_id=rule_id,
        rule_version=1,
        severity=severity,
        weight=weight,
        title="t",
        explanation="e",
        evidence=(Evidence(kind=EvidenceKind.FILE_SPAN, **evidence),) if evidence else (),
    )


def candidate(name: str, reported: bool, *findings: Finding, url: str | None = None) -> Candidate:
    def snap(version: str) -> VersionSnapshot:
        return VersionSnapshot(
            ref=PackageVersionRef(ecosystem="npm", name=name, version=version),
            publish=PublishInfo(published_at=T0, publisher="p"),
            manifest={"big": "x" * 1000},
        )

    return Candidate(
        change=Change(new=snap("1.0.1"), previous=snap("1.0.0"), repository_url=url),
        findings=findings,
        history=(StageDecision(stage="correlate", forwarded=reported, reason="r"),),
    )


def run_dir(tmp_path: Path, candidates: list[Candidate]) -> Path:
    manifest = RunManifest(
        run_id="r1",
        tool_version="0",
        ecosystem="npm",
        as_of=T0,
        window=Window(start=datetime(2026, 10, 27, tzinfo=UTC), end=T0),
        cursor_since=0,
        cursor_until=1,
        snapshot_sha256="0",
        changes_sha256="0",
        change_count=len(candidates),
        skipped_count=0,
        packages_seen=len(candidates),
    )
    (tmp_path / "manifest.json").write_text(manifest.model_dump_json())
    write_jsonl(tmp_path / "correlate.jsonl", candidates)
    return tmp_path


def test_report_orders_by_score_and_drops_manifests(tmp_path: Path) -> None:
    low = candidate("low", True, finding("npm.install-hook", Severity.MEDIUM, 5.0))
    high = candidate(
        "high",
        True,
        finding("static.network", Severity.LOW, 1.0, path="a.js"),
        finding("static.network", Severity.LOW, 1.0, path="b.js"),  # counted once
        finding("npm.publish-method.downgrade", Severity.HIGH, 5.0),
        finding("repo.compared", Severity.INFO, 0.0),
    )
    quiet = candidate("quiet", False)
    report = build_report(run_dir(tmp_path, [low, quiet, high]))
    assert [e.name for e in report.entries] == ["high", "low"]
    top = report.entries[0]
    assert top.score == 6.0 and top.severity == Severity.HIGH
    assert [(t.rule_id, t.count) for t in top.score_terms] == [
        ("npm.publish-method.downgrade", 1),
        ("static.network", 2),
    ]
    assert report.versions == 3 and report.by_severity == {"high": 1, "medium": 1}
    assert "x" * 1000 not in report.model_dump_json()


def test_publish_is_byte_stable_and_replaces_old_pages(tmp_path: Path) -> None:
    directory = run_dir(tmp_path, [candidate("a", True, finding("x", Severity.MEDIUM, 1.0))])
    publish_report(directory)
    first = (directory / "report" / "report.json").read_bytes()
    stale = directory / "report" / "entries" / "9999-old.md"
    stale.write_text("old")
    publish_report(directory)
    assert (directory / "report" / "report.json").read_bytes() == first
    assert not stale.exists()
    assert json.loads(first)["entries"][0]["name"] == "a"
    assert (directory / "report" / "index.md").read_text().count("[a@1.0.1]") == 1


def test_stage5_output_is_ignored_and_old_reports_still_load(tmp_path: Path) -> None:
    # Stage 5 was removed (decision 0022): a leftover sandbox.jsonl no longer changes the
    # report, and a report.json written with the old `sandbox` block still loads.
    a = candidate("a", True, finding("npm.install-hook", Severity.MEDIUM, 3.0))
    b = candidate("b", True, finding("npm.install-hook", Severity.MEDIUM, 4.0))
    directory = run_dir(tmp_path, [a, b])
    analysed = a.model_copy(
        update={"findings": (*a.findings, finding("sandbox.bait-exfil", Severity.CRITICAL, 10.0))}
    )
    write_jsonl(directory / "sandbox.jsonl", [analysed, b])
    (directory / "sandbox.json").write_text(json.dumps({"network": "airgapped", "counts": {}}))
    report = build_report(directory)
    assert [e.name for e in report.entries] == ["b", "a"]
    assert "sandbox" not in report.model_dump()
    assert "Stage 5" not in render_index(report)
    old = json.loads(report.model_dump_json())
    old["sandbox"] = {"network": "airgapped", "counts": {"reported": 2}}
    assert Report.load_json(json.dumps(old)) == report
    assert Report.model_validate(old) == report
    assert stage_of("sandbox.bait-exfil") == "other"


def test_stage_of_rules() -> None:
    assert stage_of("npm.install-hook") == "Stage 1: metadata"
    assert stage_of("npm.artifact.size-mismatch") == "Stage 2: static"
    assert stage_of("npm.install-script-code") == "Stage 3: capabilities"
    assert stage_of("npm.load-fingerprint") == "Stage 3: capabilities"
    assert stage_of("npm.publish-at-load") == "Stage 3: capabilities"
    assert stage_of("npm.install-agent-user-wide") == "Stage 3: capabilities"
    assert stage_of("npm.install-explained") == "Stage 3: capabilities"
    assert stage_of("npm.install-build-tool") == "Stage 3: capabilities"
    assert stage_of("agent.hostile-instructions") == "Stage 3: capabilities"
    # Stage 1's intel since decision 0029.
    for rule in (
        "npm.provenance.githead-dropped",
        "npm.dependency.known-malware",
        "npm.known-malware.self",
        "npm.combination.revived-with-new-dependency",
        "npm.dependency.fresh-foreign",
        "npm.dependency.missing",
        "npm.dependency.name-embeds-popular",
    ):
        assert stage_of(rule) == "Stage 1: intel", rule
    assert stage_of("npm.undeclared.missing") == "Stage 4: correlation"
    assert stage_of("npm.dependency.added") == "Stage 1: metadata"
    assert stage_of("repo.code-differs") == "Stage 4: repository"
    assert stage_of("correlate.follow-on") == "Stage 4: correlation"


def test_untrusted_text_cannot_escape() -> None:
    assert text("a|b <script>`x`\nnext") == r"a\|b &lt;script&gt;\`x\` next"
    # A bidi override is dropped, and flagged in bold that package text can't forge.
    assert text("safe‮txt.js") == r"safetxt.js **\[1 hidden character removed\]**"
    assert (
        text(r"**\[1 hidden character removed\]**") == r"\*\*\\\[1 hidden character removed\\\]\*\*"
    )
    assert text("\u200b") == r"**\[1 hidden character removed\]**"
    assert text("plain caf\u00e9 1.0.0") == "plain caf\u00e9 1.0.0"
    hostile = "```\n# Injected heading\n````"
    block = code(hostile)
    fence = block.split("\n", 1)[0]
    assert fence == "`````" and block.endswith("\n" + fence)
    assert hostile in block
    assert code("ok") == "```\nok\n```"


def test_hidden_payload_characters_are_dropped_and_counted() -> None:
    # GlassWorm hid code in variation selectors, os-info-checker-es6 in private-use characters.
    payload = "eval(" + "\ufe01\U000e0100" * 3 + "\ue000\U000e0041\u3164\x85\r" + ")"
    assert text(payload) == r"eval\(\) **\[11 hidden characters removed\]**"
    block = code(f"x = 1{payload}\n")
    assert block == "```\nx = 1eval()\n\n```\n\n**\\[11 hidden characters removed\\]**"
    assert strip_controls(f"a{payload}\tb\n") == "aeval()\tb\n"


def test_crlf_and_a_leading_bom_are_not_flagged() -> None:
    # Windows- and BOM-prefixed files are ordinary: their snippets get no marker, and the
    # output is what LF text gives.
    assert code("\ufeffa\r\nb\r\n") == code("a\nb\n") == "```\na\nb\n\n```"
    assert text("\ufeffname\r\n") == "name"
    assert code("a\rb") == "```\nab\n```\n\n**\\[1 hidden character removed\\]**"


def test_links_only_for_plain_https() -> None:
    assert link("https://github.com/o/r", "repo") == "[repo](<https://github.com/o/r>)"
    assert link("https://www.npmjs.com/package/@s/x", "npm") == (
        "[npm](<https://www.npmjs.com/package/@s/x>)"
    )
    for url in (
        "javascript:alert(1)",
        "https://x.test/a b>",
        "https://www.npmjs.com@evil.example/",
        "https://x.test/\x01",
        "https://x.test/\u202e",
        "https://x.test/a\\b",
        'https://x.test/"x',
        "https://exa\u043cple.com/",
        "http://x.test/",
    ):
        rendered = link(url, "x")
        assert "](" not in rendered and "(not linked)" in rendered, url


def outside_code_spans(markdown: str) -> str:
    """`markdown` with its inline code spans (fence, content, fence) removed."""
    return re.sub(r"(`+).*?(?<!`)\1(?!`)", "", markdown)


@pytest.mark.parametrize(
    "url",
    [
        "https://www.npmjs.com@evil.example/",  # user info: really goes to evil.example
        "https://npm\u0458s.com/x",  # Cyrillic je: a homoglyph host
        "https://x.test/a b",
        "http://www.example.com/",
        "https://x.test/```",
        "`https://x.test/`",
        "https://x.test/a|b\\|c",
        "https://x.test/\u202eevil",
        "https://x.test/\nwww.evil.example",
    ],
)
def test_rejected_urls_cannot_be_autolinked(url: str) -> None:
    # GitHub's extended autolinks and linkify previews link bare URLs, www. hosts and e-mail
    # addresses in text, never inside code: so nothing URL-like may be left outside the span.
    rendered = link(url, "x")
    assert "(not linked)" in rendered
    outside = outside_code_spans(rendered)
    assert "://" not in outside and "www." not in outside and "@" not in outside, rendered
    assert "\n" not in rendered
    # A table cell can't be ended early: every pipe is escaped.
    assert re.search(r"(?<!\\)\|", rendered) is None


def test_rejected_url_spans() -> None:
    assert link("https://www.npmjs.com@evil.example/", "npm") == (
        "`https://www.npmjs.com@evil.example/` (not linked)"
    )
    assert link("https://x.test/``a", "x") == "```https://x.test/``a``` (not linked)"
    assert link("`x`", "x") == "`` `x` `` (not linked)"
    assert link("a|b", "x") == "`a\\|b` (not linked)"
    assert link("https://x.test/\u202e", "x") == (
        r"`https://x.test/` (not linked) **\[1 hidden character removed\]**"
    )
    assert link("\u200b", "x") == r"(empty URL, not linked) **\[1 hidden character removed\]**"
    assert link("", "x") == "(empty URL, not linked)"
    assert link(None, "x") == "n/a"


def test_page_names_are_safe(tmp_path: Path) -> None:
    hostile = candidate("../../etc/passwd", True, finding("x", Severity.MEDIUM, 1.0))
    (entry,) = build_report(run_dir(tmp_path, [hostile])).entries
    name = page_name(entry)
    assert "/" not in name and not name.startswith(".") and name.startswith("0001-")
    page = render_entry(entry)
    assert "<script" not in page


@pytest.mark.parametrize(
    ("network", "expected"),
    [
        (None, (0, False)),  # a report from before Stage 4 recorded it
        ({"still_failing": 3, "retry_skipped": None}, (3, False)),
        ({"still_failing": 40, "retry_skipped": "outage"}, (40, True)),
        ({"still_failing": True}, (0, False)),  # malformed: not a count
        ({"still_failing": "3"}, (0, False)),
        ("garbage", (0, False)),
    ],
)
def test_network_uncompared_versions_are_said_in_the_index(
    network: object, expected: tuple[int, bool]
) -> None:
    correlation = {} if network is None else {"repo_network": network}
    report = make_report("r", correlation=correlation)
    assert report.network_uncompared() == expected
    index = render_index(report)
    count, outage = expected
    assert ("not compared with their repository" in index) == bool(count)
    assert ("skipped as an outage" in index) == outage


@pytest.mark.parametrize(
    ("lookups", "expected"),
    [
        (None, (0, False)),  # a report from before Stage 4 retried dependency lookups
        ({"still_failing": 2, "retry_skipped": None}, (2, False)),
        ({"still_failing": 30, "retry_skipped": "outage"}, (30, True)),
        ({"still_failing": False}, (0, False)),
        ("garbage", (0, False)),
    ],
)
def test_failed_dependency_lookups_are_said_in_the_index(
    lookups: object, expected: tuple[int, bool]
) -> None:
    correlation = {} if lookups is None else {"dependency_lookups": lookups}
    report = make_report("r", correlation=correlation)
    assert report.dependency_network_failures() == expected
    assert report.network_uncompared() == (0, False)  # the repository count is separate
    index = render_index(report)
    count, outage = expected
    assert (f"**{count:,} dependency lookups failed**" in index) == bool(count)
    assert ("skipped as an outage" in index) == outage


@pytest.mark.parametrize(
    ("stage4", "stage1", "expected"),
    [
        (None, {"still_failing": 3, "retry_skipped": None}, (3, False)),
        ({"still_failing": 1, "retry_skipped": None}, {"still_failing": 2}, (3, False)),
        ({"still_failing": 0}, {"still_failing": 25, "retry_skipped": "outage"}, (25, True)),
        ({"still_failing": 4, "retry_skipped": "outage"}, None, (4, True)),
    ],
)
def test_stage1_dependency_lookup_failures_count_too(
    stage4: object, stage1: object, expected: tuple[int, bool]
) -> None:
    """Since decision 0029 most dependency lookups are Stage 1's (`intel`, copied from
    `triage.json` into `correlate.json`): their failures are said with Stage 4's."""
    correlation: dict[str, object] = {}
    if stage4 is not None:
        correlation["dependency_lookups"] = stage4
    if stage1 is not None:
        correlation["intel"] = {"known_bad": None, "dependency_lookups": stage1}
    assert make_report("r", correlation=correlation).dependency_network_failures() == expected


def test_the_score_caps_generic_low_rules_and_says_so(tmp_path: Path) -> None:
    lows = [finding(rule, Severity.LOW, 1.0) for rule in sorted(GENERIC_LOW)[:5]]
    hook = finding("npm.install-hook", Severity.MEDIUM, 3.0)
    capped = candidate("capped", True, hook, *lows)
    plain = candidate("plain", True, hook)
    other = candidate("other", True, hook, finding("npm.r", Severity.LOW, 1.0))
    report = build_report(run_dir(tmp_path, [capped, plain, other]))
    by_name = {e.name: e for e in report.entries}
    assert by_name["capped"].score == 3.0 + GENERIC_LOW_CAP
    rendered = render_entry(by_name["capped"])
    assert "the generic Stage 2 rules (static.browser-credential-decrypt, " in rendered
    assert "together count at most 3" in rendered
    assert by_name["other"].score == 4.0  # other LOW-only rules count in full
    assert "together count" not in render_entry(by_name["plain"])
    assert "together count" not in render_entry(by_name["other"])


def test_a_report_written_under_the_old_low_cap_still_says_so() -> None:
    """Stage 4 versions 7 to 28 capped every LOW-only rule: an old `report.json` whose score
    the generic cap doesn't explain keeps the old wording."""
    terms = (
        ScoreTerm(rule_id="npm.install-hook", severity=Severity.MEDIUM, weight=3.0, count=1),
        *(
            ScoreTerm(rule_id=f"npm.r{i}", severity=Severity.LOW, weight=1.0, count=1)
            for i in range(4)
        ),
    )
    entry = report_entry(1, "old", "1.0.1", 6.0, Severity.MEDIUM)
    old = entry.model_copy(update={"score_terms": terms})
    assert score_rule(old) == (
        "Each rule counts once, at its largest weight; rules with only LOW findings together "
        "count at most 3."
    )
    new = old.model_copy(update={"score": 7.0})
    assert score_rule(new) == "Each rule counts once, at its largest weight."


def test_via_is_left_out_of_a_report_written_before_the_funnel() -> None:
    """A report entry from before decision 0030 has no `via`: it reads and writes as before."""
    old = report_entry(1, "kx", "1.0.0", 7.0, Severity.HIGH)
    assert old.via is None and "via" not in json.loads(old.model_dump_json())
    new = old.model_copy(update={"via": "audit"})
    assert json.loads(new.model_dump_json())["via"] == "audit"
    assert ReportEntry.model_validate_json(new.model_dump_json()) == new


def test_entered_rides_along_and_a_report_without_it_still_loads() -> None:
    """`ReportEntry.entered` (Ultrareview of #7) tells an audit draw from a shadow-mode gate
    loss; it is left out when None, so a report written before it reads the same."""
    old = report_entry(1, "kx", "1.0.0", 7.0, Severity.HIGH).model_copy(update={"via": "audit"})
    assert "entered" not in json.loads(old.model_dump_json())
    drawn = old.model_copy(update={"entered": "audit"})
    assert json.loads(drawn.model_dump_json())["entered"] == "audit"
    assert ReportEntry.model_validate_json(drawn.model_dump_json()) == drawn
    report = make_report("r1", old, correlation={"funnel": {"mode": "shadow"}})
    assert Report.load_json(report.model_dump_json()).funnel_mode() == "shadow"
    assert make_report("r1").funnel_mode() is None


def test_an_entry_copies_stage_4s_entered_and_via(tmp_path: Path) -> None:
    drawn = candidate("drawn", True, finding("x", Severity.MEDIUM, 3.0))
    decision = drawn.history[-1].model_copy(update={"entered": "audit", "via": "audit"})
    drawn = drawn.model_copy(update={"history": (decision,)})
    (entry,) = build_report(run_dir(tmp_path, [drawn])).entries
    assert (entry.entered, entry.via) == ("audit", "audit")


def test_an_entry_names_the_repository_its_own_manifest_names(tmp_path: Path) -> None:
    """Review items join releases of one repository by the release's own manifest (decision
    0036), normalised; none named gives None, and the field is left out of the file."""
    named = candidate("named", True, finding("x", Severity.MEDIUM, 3.0))
    manifest = {"repository": {"type": "git", "url": "git+https://github.com/o/r.git"}}
    new = named.change.new.model_copy(update={"manifest": manifest})
    named = named.model_copy(update={"change": named.change.model_copy(update={"new": new})})
    plain = candidate("plain", True, finding("x", Severity.MEDIUM, 2.0), url="https://x.invalid/")
    report = build_report(run_dir(tmp_path, [named, plain]))
    assert [(e.name, e.repository) for e in report.entries] == [
        ("named", "https://github.com/o/r"),
        ("plain", None),  # the packument's top-level repository is not the release's claim
    ]
    written = json.loads(report.model_dump_json())["entries"]
    assert "repository" in written[0] and "repository" not in written[1]
    # A report written before W16 has no such field and still loads.
    assert Report.load_json(report.model_dump_json(exclude={"entries": {0: {"repository"}}}))
