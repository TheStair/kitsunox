import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from conftest import TarEntry, make_tar_gz
from kitsunox.core.run import DataDir
from kitsunox.evaluation import confirmed as C

FRAME = "\n---\n_-= Per source details. Do not edit below this line.=-_\n\n"
GHSA = (
    "Any computer that has this package installed or running should be considered fully "
    "compromised. All secrets and keys stored on that computer should be rotated immediately from "
    "a different computer. The package should be removed, but as full control of the computer may "
    "have been given to an outside entity, there is no guarantee that removing the package will "
    "remove all malicious software resulting from installing it."
)
WHAT = (
    "index.js line 4 registers a handler that sends the contents of the user's token file to a "
    "host the publisher controls as soon as the module is loaded."
)
AS_OF = datetime(2026, 12, 29, 5, tzinfo=UTC)


def source(name: str, body: str) -> str:
    return f"## Source: {name} ({'ab' * 32})\n{body}\n\n"


@pytest.mark.parametrize(
    ("details", "described"),
    [
        (FRAME + source("amazon-inspector", WHAT), True),
        (FRAME + source("ghsa-malware", GHSA) + source("amazon-inspector", WHAT), True),
        ("Malicious package. " + WHAT + "\n" + FRAME + source("ghsa-malware", GHSA), True),
        (GHSA + " " + WHAT, True),  # a standard paragraph hides nothing after it
        (FRAME + source("ghsa-malware", GHSA), False),
        (FRAME + source("ghsa-malware", GHSA.replace(". ", ".\n")), False),
        (
            FRAME
            + source("amazon-inspector", "The package @a/b was found to contain malicious code."),
            False,
        ),
        ("The package was compromised and malicious code added.\n" + FRAME, False),
        (
            FRAME
            + source(
                "ossf-package-analysis",
                "The OpenSSF Package Analysis project identified '@a/b' @ 77.77.79 (npm) as "
                "malicious.\n\nIt is considered malicious because:\n\n- The package communicates "
                "with a domain associated with malicious activity.\n\n- The package executes one "
                "or more commands associated with malicious behavior.",
            ),
            False,
        ),
        ("Looks bad.", False),
        ("", False),
        (None, False),
        (["x" * 200], False),
    ],
)
def test_describes_behaviour(details: object, described: bool) -> None:
    assert C.describes_behaviour(details) is described


def write(directory: Path, record: str, **kw: object) -> None:
    raw = {"id": record, "modified": "2026-12-28T00:00:00.5Z", "details": WHAT, **kw}
    (directory / f"{record}.json").write_text(json.dumps(raw))


def test_raw_records(tmp_path: Path) -> None:
    write(tmp_path, "MAL-2026-1")
    write(tmp_path, "MAL-2026-2", details=GHSA)
    write(tmp_path, "MAL-2026-3", modified="2026-12-29T06:00:00Z")  # changed after the set
    write(tmp_path, "MAL-2026-4", id="MAL-2026-9")
    (tmp_path / "MAL-2026-5.json").write_text("[" * 9)
    (tmp_path / "MAL-2026-6.json").write_text("[]")
    texts = C.load_texts(DataDir(tmp_path), "npm", "set", AS_OF, tmp_path)
    assert texts.source == "records"
    empty = texts.digest()
    found = [texts.of(f"MAL-2026-{i}") for i in range(1, 8)]
    assert found == [True, False, None, None, None, None, None]
    assert texts.of("../MAL-2026-1") is None
    assert texts.digest() != empty


def test_kept_text(tmp_path: Path) -> None:
    data = DataDir(tmp_path)
    nothing = C.load_texts(data, "npm", "set", AS_OF)
    assert nothing.source is None and nothing.of("MAL-2026-1") is None
    kept = C.LabelText(
        ecosystem="npm", label_set="set", source_sha256="0", described=("MAL-2026-1",)
    )
    _, sha = C.label_text_store(data).save("npm", "set", kept)
    texts = C.load_texts(data, "npm", "set", AS_OF)
    assert (texts.source, texts.digest()) == ("sync", sha)
    assert texts.of("MAL-2026-1") is True and texts.of("MAL-2026-2") is False
    C.label_text_store(data).path("npm", "set").write_text('{"schema_version": 1, "descr')
    assert C.load_texts(data, "npm", "set", AS_OF).source is None


def test_a_quote_must_be_in_the_tarball() -> None:
    tgz = make_tar_gz([TarEntry("package/index.js", b"one\nconst payload = 'inert words';\n")])
    C.check_quote(tgz, "index.js", 2, "payload = 'inert")
    for file, line, quote, why in (
        ("index.js", 1, "payload = 'inert", "doesn't have that text"),
        ("index.js", 9, "payload = 'inert", "has 3 lines"),
        ("index.js", 0, "payload = 'inert", "has 3 lines"),
        ("other.js", 2, "payload = 'inert", "no file"),
        ("index.js", 2, "const", "8 to 500"),
        ("index.js", 2, "        ", "8 to 500"),
    ):
        with pytest.raises(ValueError, match=why):
            C.check_quote(tgz, file, line, quote)


def test_quotes_are_appended_and_dated(tmp_path: Path) -> None:
    assert C.read_quotes(tmp_path, "npm", AS_OF) == ({}, None)
    first = C.PayloadQuote(
        ecosystem="npm",
        name="a",
        version="1.0.0",
        run_id="r",
        tarball="0" * 64,
        file="index.js",
        line=2,
        quote="inert words",
        by="claude",
        at=AS_OF - timedelta(days=2),
    )
    C.append_quote(tmp_path, first)
    with C.quotes_path(tmp_path).open("a") as handle:
        handle.write("damaged\n")
    C.append_quote(
        tmp_path, first.model_copy(update={"at": AS_OF - timedelta(days=1), "withdrawn": True})
    )
    C.append_quote(
        tmp_path, first.model_copy(update={"name": "b", "at": AS_OF + timedelta(days=1)})
    )
    earlier, _ = C.read_quotes(tmp_path, "npm", AS_OF - timedelta(days=2))
    assert dict(earlier) == {("a", "1.0.0"): first}
    now, digest = C.read_quotes(tmp_path, "npm", AS_OF)
    assert dict(now) == {} and digest is not None  # withdrawn; `b` is quoted after `as_of`
    later, _ = C.read_quotes(tmp_path, "npm", AS_OF + timedelta(days=2))
    assert list(later) == [("b", "1.0.0")]
    assert C.read_quotes(tmp_path, "pypi", AS_OF) == ({}, None)
