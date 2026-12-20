"""`static.invisible-unicode` (step 4 W21b): a payload written in variation selectors. The
fixtures are inert text, never run: the hidden bytes spell a harmless expression, and the
visible decoder hands them to a recorder, not to `eval`."""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from kitsunox.core.models import Severity
from kitsunox.core.rules import rules_fingerprint
from kitsunox.rules.invisible import MIN_RUN, InvisibleUnicode, decode, preview
from kitsunox.rules.static import RULES
from kitsunox.stages.correlate import decide
from kitsunox.stages.static import BaseFiles, ContentCache, NewContent, content_matches
from kitsunox.util.hashing import sha256_hex

RULE = InvisibleUnicode()


def hide(data: bytes) -> str:
    """`data` as variation selectors (the inverse of `decode`)."""
    return "".join(chr(0xFE00 + b) if b < 16 else chr(0xE0100 + b - 16) for b in data)


# The GlassWorm shape: an empty-looking template literal decoded byte by byte, then handed on.
PAYLOAD = hide(b"1 + 1; /* inert test payload */")
GLASSWORM = (
    "const seen = [];\n"
    "const s = (v) => [...v].map((c) => { const p = c.codePointAt(0);\n"
    "  return p >= 0xfe00 && p <= 0xfe0f ? p - 0xfe00 : p - 0xe0100 + 16; });\n"
    f"seen.push(Buffer.from(s(`{PAYLOAD}`)).toString());\n"
)
EMOJI = "const hearts = '" + "\u2764\ufe0f" * 40 + "'; // forty red hearts, one selector each\n"


def reported(path: str, text: str) -> list[str]:
    content = text.encode()
    item = NewContent(path=path, sha256=sha256_hex(content), size=len(content), first_version="1")
    matches = content_matches(item, content, BaseFiles(None), ContentCache(None, RULES))
    return [f"{m.rule_id}:{m.severity.value}" for m in matches if m.rule_id == RULE.id]


def test_decode_round_trip() -> None:
    data = bytes(range(256))
    assert decode(hide(data)) == data
    assert preview(b"ab\x00") == "ab\\x00"
    assert preview(b"x" * 60).endswith("...")


def test_glassworm_shape_fires_medium() -> None:
    (match,) = RULE.evaluate_text(GLASSWORM)
    assert (match.rule_id, match.severity, match.weight) == (RULE.id, Severity.MEDIUM, 3.0)
    assert match.line == 4
    assert "1 + 1; /* inert test payload */" in match.snippet
    assert f"has {len(PAYLOAD)}" in match.explanation
    assert decide([match.finding("index.js")]).forwarded  # MEDIUM reports on its own
    assert reported("index.js", GLASSWORM) == ["static.invisible-unicode:medium"]
    assert reported("src/x.ts", GLASSWORM) == ["static.invisible-unicode:medium"]


def test_emoji_selectors_give_nothing() -> None:
    assert RULE.evaluate_text(EMOJI) == ()


def test_run_length_threshold() -> None:
    assert RULE.evaluate_text("x = `" + hide(b"a" * (MIN_RUN - 1)) + "`") == ()
    assert len(RULE.evaluate_text("x = `" + hide(b"a" * MIN_RUN) + "`")) == 1


def test_supplementary_selectors_alone() -> None:
    run = hide(bytes(range(16, 16 + MIN_RUN)))  # U+E0100.. only
    (match,) = RULE.evaluate_text(f"const k = '{run}';")
    assert "\\x10" in match.snippet


def test_only_javascript_and_typescript_files() -> None:
    assert reported("README.md", GLASSWORM) == []
    assert reported("data/glyphs.txt", GLASSWORM) == []
    assert reported("lib/index.mjs", GLASSWORM) == ["static.invisible-unicode:medium"]


def test_one_finding_at_the_longest_run() -> None:
    text = "a = `" + hide(b"s" * 20) + "`;\nb = `" + hide(b"l" * 40) + "`;\n"
    (match,) = RULE.evaluate_text(text)
    assert match.line == 2 and "2 runs" in match.explanation and "(60 in all" in match.explanation


def test_registered() -> None:
    assert RULE.id in {r.id for r in RULES}
    without = [r for r in RULES if r.id != RULE.id]
    assert rules_fingerprint(RULES) != rules_fingerprint(without)


@given(st.text(max_size=300))
def test_never_fires_without_a_run(text: str) -> None:
    runs = RULE.evaluate_text(text)
    if not any(0xFE00 <= ord(c) <= 0xFE0F or 0xE0100 <= ord(c) <= 0xE01EF for c in text):
        assert runs == ()
