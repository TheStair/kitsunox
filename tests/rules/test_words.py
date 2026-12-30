"""Expressions run only where the words they need are (decision 0055, `rules.words`): the same
matches as searching the whole text. `st.from_regex` writes texts each expression matches, so a
word missing from a rule's list fails here."""

from __future__ import annotations

import base64
import re

import pytest
from hypothesis import given
from hypothesis import strategies as st

from kitsunox.rules import browser_credentials, invisible, padding, signatures
from kitsunox.rules.static import RULES, DynamicCode, RegexRule
from kitsunox.rules.words import finditer, lowered
from kitsunox.util import encoded

WORDED = [rule for rule in RULES if isinstance(rule, RegexRule) and rule.words]
ODD = {"s": "\u017f", "S": "\u017f", "i": "\u0131", "I": "\u0130", "k": "\u212a", "K": "\u212a"}


def spans(matches: object) -> list[tuple[int, int]]:
    return [m.span() for m in matches]  # type: ignore[attr-defined]


@pytest.mark.parametrize("rule", WORDED, ids=lambda rule: rule.id)
@given(data=st.data())
def test_a_rule_s_words_are_in_everything_it_matches(rule: RegexRule, data: st.DataObject) -> None:
    texts = data.draw(st.lists(st.from_regex(rule.pattern), min_size=1, max_size=3))
    text = data.draw(st.sampled_from(["", " ", "x", "\n"])).join(texts)
    if rule.pattern.flags & re.IGNORECASE and data.draw(st.booleans()):
        text = "".join(ODD.get(c, c) for c in text)
    found = list(rule.pattern.finditer(text))
    if not rule.pattern.flags & re.IGNORECASE or text == "".join(texts):
        assert found
    for match in found:
        held = lowered(match.group(0))
        assert any(held.startswith(w) if rule.leading else w in held for w in rule.words)
    assert spans(finditer(rule.pattern, text, rule.words, leading=rule.leading)) == spans(found)


def test_the_worded_rules() -> None:
    assert {r.id for r in WORDED} == {
        "static.exfil-endpoint", "static.webhook-placeholder", "static.function-require",
    }  # fmt: skip
    assert all(word == word.lower() for rule in WORDED for word in rule.words)


def test_letters_a_case_blind_expression_takes_for_ascii_ones() -> None:
    blind = re.compile("[a-z]", re.IGNORECASE)
    every = "".join(map(chr, range(0x110000)))
    taken = {c for c in blind.findall(every) if not c.isascii()}
    assert taken == {"\u017f", "\u0131", "\u0130", "\u212a"}
    for char in taken:
        assert lowered(char).isascii() and re.fullmatch(lowered(char), char, re.IGNORECASE)
    assert len(lowered(every)) == len(every)  # places in it are places in the text


SIGNED = [(s, i) for s in signatures.SIGNATURES for i in range(len(s.patterns))]


@pytest.mark.parametrize(("signature", "index"), SIGNED, ids=lambda v: getattr(v, "id", str(v)))
@given(data=st.data())
def test_a_signature_s_words_are_in_everything_it_matches(
    signature: signatures.Signature, index: int, data: st.DataObject
) -> None:
    text = data.draw(st.from_regex(signature.patterns[index]))
    assert len(signature.words) == len(signature.patterns)
    found = signature.search(index, text)
    assert found is not None and found.span() == spans(signature.patterns[index].finditer(text))[0]


EVALS = ("eval(", "eval (", "x.eval(", "$eval(", "aeval(", "\u00e9eval(", " ", "\n", "e", "eva",
         "new Function(", "new  Function (", "vm.runInNewContext(", "vm.runInContext (",
         "vm.Script(", "neweval(", "eval")  # fmt: skip


@given(text=st.lists(st.sampled_from(EVALS), max_size=8).map("".join))
def test_dynamic_code_starts_with_its_word(text: str) -> None:
    before = re.compile(
        r"(?<![\w.$])eval\s*\(|new\s+Function\s*\(|vm\.runIn(?:New|This)?Context\s*\("
        r"|vm\.Script\s*\(",
    )
    assert spans(DynamicCode.pattern.finditer(text)) == spans(before.finditer(text))


@given(
    text=st.lists(
        st.sampled_from(["a", "\n", " ", "\t", "\0", " " * 98, " " * 99, " " * 100, "\t" * 120]),
        max_size=8,
    ).map("".join)
)
def test_a_padded_run_starts_with_its_first_character(text: str) -> None:
    before = re.compile(r"(?<![ \t\x00])[ \t\x00]{100,}(?=[^\s\x00])")
    assert spans(padding.PaddedCode._RUN.finditer(text)) == spans(before.finditer(text))


def test_ascii_text_holds_no_invisible_run() -> None:
    assert not any(invisible.RUN.search(chr(c) * 99) for c in range(128))


def test_browser_gate_words() -> None:
    before = re.compile(
        r"local[ _]state|safe[ _]storage|peanuts|encrypted_key|os_crypt|protecteddata"
        r"|cryptunprotectdata|dpapi|win32crypt|generic-?password|libsecret|secretstorage"
        r"|secret-tool|kwallet|freedesktop\.secrets|saltysalt"
    )
    words = browser_credentials.GATE_WORDS
    assert all(before.fullmatch(word) for word in words) and len(set(words)) == len(words) == 19


# --- encoded data: hints before the runs are looked for ---

B64 = "aB3+/xYz09Qw"
RUNS = (B64 * 16, B64 * 17, B64 * 17 + "==", B64 * 25 + "=", "=", " ", ";", "\n", "\r\n", "'", "a",
        B64 * 4 + "\n", "  " + B64 * 4 + "\n", B64 * 3 + "Zz9\r\n", "p.push('aB3dEf12');", "\u00e9",
        "p.push( \"aB3dEf12\" ) , ", "p.push('ab')", B64 * 4 + "aB3 \n")  # fmt: skip


@given(text=st.lists(st.sampled_from(RUNS), max_size=16).map("".join))
def test_encoded_runs_are_those_of_the_whole_search(text: str) -> None:
    assert spans(encoded._bare_runs(text)) == spans(encoded._BARE.finditer(text))
    if encoded._WRAPPED.search(text):
        assert encoded._WRAPPED_LINE.search(text)
    if encoded._PUSHED.search(text):
        assert len(encoded._PUSH.findall(text)) >= encoded.CHAIN_SHORT[0]


def test_the_encoded_hints_are_reached() -> None:
    pushed = "p.push('aB3dEf12');" * 8 + "\n" + "p.push('x');" * 9
    assert encoded._PUSHED.search(pushed) and encoded._spans(pushed) == [(0, 8 * 19 + 1)]
    wrapped = (B64 * 5 + "\n") * 4
    assert [s.kind for s in encoded.segments(wrapped)] == ["wrapped"]
    for lead in range(9):  # a run found wherever the samples fall
        (run,) = encoded._bare_runs("." * lead + "aB3x" * 50 + ".")
        assert run.span() == (lead, lead + 200)


def test_a_string_table_needs_its_words() -> None:
    body = base64.b64encode(b"hidden string").decode()
    table = f'const t=["{body}","{body}","{body}"];const k = 0x00;'
    assert "hidden string" in list(signatures.decoded_strings(table))
