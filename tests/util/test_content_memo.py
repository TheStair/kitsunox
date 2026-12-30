"""Results kept by a file's bytes (`util.content_memo`)."""

from kitsunox.util.content_memo import ContentMemo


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
