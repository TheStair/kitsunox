"""`util.excerpt`: a large file's first and last bytes, from a stream or from bytes held."""

import base64

from hypothesis import given
from hypothesis import strategies as st

from embedded_fixtures import noise
from kitsunox.util.excerpt import ExcerptReader, excerpt_of


@given(st.binary(max_size=400), st.integers(1, 60), st.integers(1, 90))
def test_a_stream_and_the_whole_file_give_the_same_excerpt(
    content: bytes, limit: int, size: int
) -> None:
    reader = ExcerptReader(limit)
    for start in range(0, len(content), size):
        reader.feed(content[start : start + size])
    found = reader.excerpt()
    assert found == excerpt_of(content, limit)
    assert found.first == content[:limit] and found.size == len(content)
    assert content.endswith(found.last) and len(found.last) <= limit
    before = content[: len(content) - len(found.last)]
    assert found.lines_before == before.count(b"\n")


def test_the_last_bytes_start_past_a_run_from_the_middle() -> None:
    content = b"start\n" + base64.b64encode(noise(3000)) + b"\nend of file\n"
    assert excerpt_of(content, 100).last == b"\nend of file\n"
