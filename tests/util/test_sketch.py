"""Code sketches for the link store (`util/sketch.py`, step 4 W23). Inert text only."""

from kitsunox.util.sketch import (
    BANDS,
    BINS,
    EMPTY,
    MAX_TOKENIZE_BYTES,
    MIN_TOKENS,
    jaccard,
    minhash,
    sketch,
    tokens,
    unpack,
)

CODE = b"""
// a comment that is dropped
const os = require('os');
function collect(target) {
  const info = { host: os.hostname(), user: os.userInfo().username, dir: process.cwd() };
  for (let i = 0; i < 3; i++) { info['k' + i] = target[i]; }
  return JSON.stringify(info);
}
module.exports = collect;
"""


def test_identifiers_are_normalised_and_comments_dropped() -> None:
    stream = tokens("const alpha = require('x'); // note\nalpha(beta);")
    assert stream == ["const", "I", "=", "require", "(", "'x'", ")", ";", "I", "(", "I", ")", ";"]


def test_renamed_identifiers_keep_the_ident_hash_and_the_sketch() -> None:
    renamed = CODE.replace(b"collect", b"gather").replace(b"info", b"data")
    a, b = sketch(CODE), sketch(renamed)
    assert a.sha256 != b.sha256
    assert a.ident == b.ident
    assert a.mins == b.mins and jaccard(a.mins, b.mins) == 1.0


def test_a_small_edit_stays_near_and_a_different_file_does_not() -> None:
    edited = CODE.replace(b"i < 3", b"i < 4")
    other = b"export default class Widget { render() { return this.props.items.map(x => x * 2); } }"
    assert jaccard(sketch(CODE).mins, sketch(edited).mins) >= 0.8
    assert jaccard(sketch(CODE).mins, sketch(other * 3).mins) < 0.5


def test_short_files_are_not_linkable() -> None:
    assert not sketch(b"module.exports = 1;").linkable
    assert sketch(CODE).linkable
    count = sketch(CODE).tokens
    assert count is not None and count >= MIN_TOKENS


def test_large_files_keep_only_their_hash() -> None:
    big = b"a;" * (MAX_TOKENIZE_BYTES // 2 + 1)
    found = sketch(big)
    assert found.tokens is None and found.mins == () and found.bands() == ()
    assert found.linkable  # an identical large file still links on its hash


def test_bands_and_packing_round_trip() -> None:
    found = sketch(CODE)
    assert len(found.mins) == BINS
    assert unpack(found.packed()) == found.mins
    assert unpack(None) == () and unpack(b"short") == ()
    bands = found.bands()
    assert 0 < len(bands) <= BANDS
    assert all(len(b.split(":")[1]) == 20 for b in bands)
    assert bands == sketch(CODE).bands()  # deterministic


def test_minhash_edges() -> None:
    assert minhash(["a", "b"]) == ()
    mins = minhash(["a", "b", "c", "d", "e"])  # one shingle: one bin filled
    assert sum(v != EMPTY for v in mins) == 1
    assert jaccard((), ()) == 0.0
    assert jaccard((EMPTY,) * BINS, (EMPTY,) * BINS) == 0.0
    assert jaccard(mins, mins[:-1]) == 0.0
