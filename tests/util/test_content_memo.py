"""Results kept by a file's bytes (`util.content_memo`)."""

import pytest

from kitsunox.ecosystems.npm import links
from kitsunox.lang import javascript
from kitsunox.util.content_memo import MAX_KEPT_BYTES, ContentMemo, small_texts


def test_the_same_bytes_are_worked_out_once() -> None:
    memo: ContentMemo[int] = ContentMemo()
    asked: list[bytes] = []

    def length(content: bytes, kind: str = "") -> int:
        def build() -> int:
            asked.append(content)
            return len(content)

        return memo.get(content, build, kind)

    assert [length(b"abc"), length(bytes(bytearray(b"abc"))), length(b"ab")] == [3, 3, 2]
    assert asked == [b"abc", b"ab"]
    length(b"abc", "other")  # another question about the same bytes
    assert asked == [b"abc", b"ab", b"abc"]


def test_it_keeps_the_last_used_and_only_what_it_should() -> None:
    memo: ContentMemo[bytes] = ContentMemo(2, keep=lambda value: len(value) < 3)
    made: list[bytes] = []

    def same(content: bytes) -> bytes:
        def build() -> bytes:
            made.append(content)
            return content

        return memo.get(content, build)

    for content in (b"a", b"b", b"a", b"c", b"a", b"b", b"long", b"long"):
        assert same(content) == content
    assert made == [b"a", b"b", b"c", b"b", b"long", b"long"]


def test_small_texts_counts_what_python_holds() -> None:
    assert small_texts([]) and small_texts(["a" * 1000] * 20)
    assert not small_texts(["a" * MAX_KEPT_BYTES])
    assert not small_texts(["ab"] * 2000)  # 4,000 characters, 100 KB of objects
    assert not small_texts(["\U0001f600" * (MAX_KEPT_BYTES // 4)])  # four bytes a character


def test_a_role_file_with_a_long_endpoint_is_not_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    # review of decision 0055: 200 such files of 2 MB kept 374 MB in a worker at 34fc5ce
    memo: ContentMemo[links.Fingerprints] = ContentMemo(keep=links._FINGERPRINTS._keep)
    monkeypatch.setattr(links, "_FINGERPRINTS", memo)
    _, endpoints = links._fingerprints(b'"' + b"a" * 100_000 + b'.oast.fun"')
    assert sum(len(value) for _, value in endpoints) > 100_000 and not memo._known
    assert links._fingerprints(b'"' + b"a1" * 10 + b'.oast.fun"')[1] and len(memo._known) == 1


def test_a_file_of_many_loads_is_not_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    memo: ContentMemo[tuple[str, ...]] = ContentMemo(keep=javascript._LOADS._keep)
    monkeypatch.setattr(javascript, "_LOADS", memo)
    loads = "".join(f'require("p{i}");' for i in range(2000)).encode()
    assert len(javascript.load_specifiers(loads, "javascript")) == 2000 and not memo._known
    assert javascript.load_specifiers(b'require("a")', "javascript") == ("a",)
    assert len(memo._known) == 1
