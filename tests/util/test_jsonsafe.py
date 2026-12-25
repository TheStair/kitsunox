"""`util.jsonsafe` (fix loop F1, K-5): JSON from package content never raises past `ValueError`."""

from __future__ import annotations

import json

import pytest

from kitsunox.util.jsonsafe import MAX_JSON_DEPTH, capped, loads


def nested(depth: int, leaf: str = '"x"') -> str:
    return '{"a": [' * depth + leaf + "]}" * depth


def depth_of(value: object) -> int:
    depth = 0
    while isinstance(value, (dict, list)):
        value = value["a"] if isinstance(value, dict) else value[0]
        depth += 1
    return depth


def test_an_ordinary_document_is_json_loads() -> None:
    text = '{"name": "kx", "scripts": {"postinstall": "node x.js"}, "n": [1, 2.5, null]}'
    assert loads(text) == json.loads(text)
    assert loads(text.encode()) == json.loads(text)


@pytest.mark.parametrize("depth", [MAX_JSON_DEPTH * 2, 5_000, 100_000])
def test_a_deep_document_is_read_with_its_deep_part_cut(depth: int) -> None:
    text = '{"main": "evil.js", "deep": ' + nested(depth) + "}"
    parsed = loads(text)
    assert parsed["main"] == "evil.js"
    assert depth_of(parsed["deep"]) == MAX_JSON_DEPTH - 1  # the root is one level
    assert parsed["deep"] is not None


def test_strings_with_brackets_do_not_count_as_nesting() -> None:
    text = '{"s": "[[[{{{\\"]]]", "deep": ' + nested(2_000) + "}"
    assert loads(text)["s"] == '[[[{{{"]]]'


@pytest.mark.parametrize(
    "text", ["[" * 100_000, "[" * 100_000 + "]", '{"a": ' * 3_000, "", "{", "not json"]
)
def test_malformed_documents_raise_value_error_only(text: str) -> None:
    with pytest.raises(ValueError):
        loads(text)


def test_a_huge_integer_reads_as_javascript_reads_it() -> None:
    assert loads('{"n": ' + "9" * 5_000 + "}")["n"] == float("inf")
    assert loads('{"n": 12345678901234567890}')["n"] == 12345678901234567890


def test_capped_returns_a_shallow_value_itself() -> None:
    value = {"a": [1, {"b": 2}]}
    assert capped(value) is value
    deep = json.loads(nested(150))
    cut = capped(deep)
    assert cut is not deep and depth_of(cut) == MAX_JSON_DEPTH and depth_of(deep) == 300


def test_a_deep_package_json_still_names_its_entry_points() -> None:
    from kitsunox.ecosystems.npm.entry import _export_targets, entry_specifiers
    from kitsunox.ecosystems.npm.install import install_sources

    manifest = '{"main": "lib/a.js", "scripts": {"postinstall": "node x.js"}, "x": '
    files = {
        "package.json": (manifest + nested(100_000) + "}").encode(),
        "lib/a.js": b"1",
        "x.js": b"2",
    }
    assert "./lib/a.js" in entry_specifiers(files)
    assert "x.js" in install_sources(files)
    # `_export_targets` is iterative and keeps document order
    exports: object = "./deep.js"
    for _ in range(5_000):
        exports = {"node": [exports]}
    assert list(_export_targets(exports)) == ["./deep.js"]
    assert list(
        _export_targets({"a": "./a.js", "types": "./t.d.ts", "b": ["./b.js", "./c.js"]})
    ) == [
        "./a.js",
        "./b.js",
        "./c.js",
    ]
