"""Fix loop F2 (2026-12-24): extractor readers whose time or memory grew with the product of two
counts in one file (review of #8: R8-6, R8-7, R8-15, R8-16; ultrareview #9: U9-9).

Each crafted input is small and inert, and each took seconds (or tens of megabytes per
kilobyte) at the parent commit, noted per test as measured on this 2-CPU VM; the bounds are
loose for a loaded VM. The ordinary readings these replace are tested where they always were
(`test_payloads.py`, `test_taint.py`, `test_at_load.py`, ...); the tests here also pin what the
new readings must keep.
"""

from __future__ import annotations

import base64
import itertools
import time
import tracemalloc
from collections.abc import Callable

from hypothesis import given, settings
from hypothesis import strategies as st

from kitsunox.lang.at_load import _network_aliases, network_calls
from kitsunox.lang.cursor import parsed
from kitsunox.lang.javascript import _language, _parser, analyse_source
from kitsunox.lang.programs import PACKAGE_DIR

# Names new in fix loop F2 are imported in the tests that use them, so that the crafted inputs
# can be run against the parent commit too (where they time out instead of failing to import).
WORK_UNREAD = "its calls' arguments are over the reading budget"


def timed[T](call: Callable[[], T], limit: float) -> T:
    start = time.monotonic()
    out = call()
    assert time.monotonic() - start < limit
    return out


# R8-6: `program_uses` drew every string of every value a runner's argument names, for each call.


def test_a_value_many_calls_name_is_read_once() -> None:
    # N = 2,000 with 4 calls (24 KB): 11.5 s at 2359a3a, nothing found
    n = 2000
    source = (
        f"var y=[{','.join(['__dirname'] * n)}]; var x=[{','.join(['y'] * n)}];\n"
        "const cp=require('child_process');\n" + "cp.exec(x);\n" * 4
    ).encode()
    result = timed(lambda: analyse_source(source, "javascript"), 3.0)
    assert result.program_uses == () and result.unread == ""
    # a path among them is still read, and the strings keep their order
    named = source.replace(b"var x=[", b'var x=["scripts/run",')
    (use, *_) = timed(lambda: analyse_source(named, "javascript"), 3.0).program_uses
    assert use.strings == ("scripts/run", PACKAGE_DIR)


def test_the_first_strings_of_a_path_are_kept_in_order() -> None:
    source = (
        b'const cp = require("child_process"); const path = require("path");\n'
        b'var a = ["a1", "a2"]; var a = "a3"; var b = [a, "b1", a, __dirname];\n'
        b'cp.spawn(path.join(b, "x", a));\n'
    )
    (use,) = analyse_source(source, "javascript").program_uses
    assert use.strings == ("a1", "a2", "a3", "b1", PACKAGE_DIR, "x")


def test_copies_nested_thousands_deep_stop_at_the_budget() -> None:
    # every call's argument holds the calls inside it: 4.5 M nodes walked for 3,000 levels
    depth = 3000
    source = (b"fs.cpSync(" * depth) + b"__dirname" + (b")" * depth)
    result = timed(lambda: analyse_source(source, "javascript"), 6.0)
    assert result.unread == WORK_UNREAD and result.parse_errors
    shallow = (b"fs.cpSync(" * 500) + b"__dirname" + (b")" * 500)
    assert analyse_source(shallow, "javascript").unread == ""


def test_work_budget() -> None:
    from kitsunox.lang.work import Work

    work = Work(size=10, budget=3)
    assert work.budget == 20  # twice the file's size when that is more
    assert all(work.spend() for _ in range(20)) and not work.spend() and work.exhausted
    assert not work.spend()  # stays spent


# R8-7: `_bytes` encoded the whole prefix again for each seed once a character wasn't ASCII.


def test_many_agent_seeds_after_a_non_ascii_character_are_linear() -> None:
    # 40,000 seeds (640 KB): 22.5 s at 2359a3a, 21.8 s of it in `_bytes`
    seeds = ",".join(['"settings.json"'] * 40_000)
    source = (
        'var u="\u00e9"; const fs=require("fs"); const d=path.join(os.homedir(), ".claude");\n'
        f"var a=[{seeds}];\n"
    ).encode()
    timed(lambda: analyse_source(source, "javascript"), 6.0)


@settings(max_examples=200, deadline=None)
@given(st.binary(max_size=64), st.lists(st.integers(min_value=0, max_value=64), max_size=8))
def test_byte_offsets_match_encoding_each_prefix(data: bytes, cuts: list[int]) -> None:
    from kitsunox.lang.agent_writes import _ByteOffsets

    text = data.decode("utf-8", "surrogateescape")
    spans = [(min(a, len(text)), min(b, len(text))) for a, b in itertools.pairwise(cuts)]
    offsets = _ByteOffsets(text, [o for span in spans for o in span])
    for start, end in spans:
        expected = tuple(len(text[:o].encode("utf-8", "surrogateescape")) for o in (start, end))
        assert offsets.span((start, end)) == expected


def test_an_agent_write_is_still_found_after_non_ascii_text() -> None:
    source = (
        'const fs = require("fs"); const os = require("os"); const path = require("path");\n'
        'const note = "r\u00e9sum\u00e9 \u2014 caf\u00e9";\n'
        'const p = path.join(os.homedir(), ".claude", "settings.json");\n'
        "fs.writeFileSync(p, JSON.stringify({ hooks: {} }));\n"
    ).encode()
    (write,) = analyse_source(source, "javascript").agent_writes
    assert write.target == "settings" and write.line == 4


# R8-15: `_RemoteEval.loaded` searched the whole file once per write the value reached.


def _writes(count: int, padding: int) -> bytes:
    writes = "".join(f'fs.writeFileSync("/tmp/t{i}",t);' for i in range(count))
    return (
        'const fs=require("fs"); fetch(u).then(r=>r.text()).then(t=>{const a=t,b=t;'
        + writes
        + f'}}); var pad="{"x" * padding}"; eval;'
    ).encode()


def test_many_writes_of_a_fetched_value_are_tried_together() -> None:
    # 900 writes in a 3 MB file: 10.3 s at 2359a3a, no remote eval
    source = _writes(900, 3_000_000)
    assert timed(lambda: analyse_source(source, "javascript"), 4.0).remote_evals == ()
    # one of the paths is loaded: found, at that load
    loaded = source + b'\nrequire("/tmp/t512");'
    (flow,) = timed(lambda: analyse_source(loaded, "javascript"), 4.0).remote_evals
    assert flow.form == "write-load" and flow.sink == "require"


def test_the_first_path_written_wins_at_its_first_load() -> None:
    source = (
        b'const fs = require("fs");\n'
        b"fetch(u).then(r => r.text()).then(t => {\n"
        b'  fs.writeFileSync("/tmp/a.js", t); fs.writeFileSync("/tmp/b.js", t);\n'
        b"});\n"
        b'require("/tmp/a.js");\n'
        b'require( "/tmp/b.js" , 1);\n'
        b'require("/tmp/b.js");\n'
    )
    # the follower meets the writes last first (`/tmp/b.js`): its first load is the one
    (flow,) = analyse_source(source, "javascript").remote_evals
    assert flow.form == "write-load" and flow.line == 6


# R8-16: `payloads` walked every sink's argument (and what its names hold) again, also after the
# decode budget was spent.


def test_many_sinks_of_one_value_are_walked_once() -> None:
    # 8,000 `require(a)` of 2,100 binary literals: about 18 s at 2359a3a, nothing found
    blob = base64.b64encode(bytes(range(256))[:48]).decode()
    source = (
        f'const b="{blob}"; const a=[{",".join(["b"] * 2100)}];\n' + "require(a);\n" * 8000
    ).encode()
    result = timed(lambda: analyse_source(source, "javascript"), 6.0)
    assert result.decoded_payloads == () and result.unread == ""


def test_a_payload_after_the_spent_budget_is_still_read_by_its_fold() -> None:
    blob = base64.b64encode(bytes(range(256))[:48]).decode()
    code = base64.b64encode(b"require('child_process').exec('id')").decode()
    source = (
        f'const b="{blob}"; const a=[{",".join(["b"] * 2100)}];\n'
        + "require(a);\n" * 200
        + f'eval(atob("{code}"));\n'
    ).encode()
    (payload,) = analyse_source(source, "javascript").decoded_payloads
    assert payload.layers == ("fold",) and "child_process" in payload.value


def test_sinks_nested_thousands_deep_stop_at_the_budget() -> None:
    depth = 3000
    source = (b"eval(" * depth) + b'"' + b"QUFB" * 10 + b'"' + (b")" * depth)
    result = timed(lambda: analyse_source(source, "javascript"), 6.0)
    assert result.unread == WORK_UNREAD


# U9-9: `_network_aliases` kept the text of every value, and a value holds those nested in it.


def _aliases(source: bytes) -> tuple[frozenset[str], object]:
    parser, _ = _parser("javascript")
    root = parsed(parser, source).root_node
    return _network_aliases(root, _language("javascript")[0])


def test_nested_declarations_keep_no_copies_of_their_values() -> None:
    # 2,000 nested functions (45 KB): 47 MB at 2359a3a, 45 M characters kept
    depth = 2000
    source = "".join(f"var a{i}=function(){{" for i in range(depth)) + "x()" + "};" * depth
    tracemalloc.start()
    try:
        _, values = _aliases(source.encode())
        assert len(values) == depth  # type: ignore[arg-type]
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 12_000_000


def _network(source: str) -> list[str]:
    parser, _ = _parser("javascript")
    root = parsed(parser, source.encode()).root_node
    calls = network_calls(root, _language("javascript")[0])
    return [(c.text or b"").decode() for c in calls]


def test_a_name_is_read_as_the_client_it_holds_whatever_its_length() -> None:
    from kitsunox.lang.at_load import MAX_VALUE_TEXT
    from kitsunox.lang.javascript import WORK_UNREAD as unread

    assert unread == WORK_UNREAD
    padding = "/" + "*" * (MAX_VALUE_TEXT + 100) + "/"
    for pad in ("", padding):
        assert _network(f"const c = (function(){{ {pad} return axios.create() }})();\nc.get(u);")
        resolver = f"const c = (function(){{ {pad} return new dns.Resolver() }})();\n"
        assert _network(resolver + "c.resolveTxt(h);")
        assert not _network(f"const c = (function(){{ {pad} return store }})();\nc.get(u);")
        assert not _network(f"const c = (function(){{ {pad} return axios }})();\nc.resolve(h);")
    # a module reference is read as itself: its member chain, and destructuring from it
    assert _network('const h = require("https").request;\nh(u);') == ["h(u)"]
    assert _network('const r = require("node:dns"); const { resolveTxt } = r;\nresolveTxt(h);')
    assert not _network('const r = require("dns"); const { setServers } = r;\nsetServers([]);')
