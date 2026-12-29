"""Decision 0048: a program inside a file too large to read or not kept
(`static.embedded-program`), and `static.encoded-blob` v8 on images that hold more than an image
and on encrypted data in an SVG's `<metadata>`. Fixtures are headers without code."""

import base64
from collections.abc import Mapping

import pytest

from embedded_fixtures import elf, noise, pe, png, svg_with_image, svg_with_metadata
from kitsunox.core.models import PackageVersionRef, PublishInfo, Severity, VersionSnapshot
from kitsunox.core.rules import FileMatch
from kitsunox.rules import encoded
from kitsunox.rules.embedded import EmbeddedProgram, passive_binary
from kitsunox.rules.encoded import MIN_TRAILING, EncodedBlob
from kitsunox.util.archive import ArtifactTree, OmittedFile
from kitsunox.util.embedded import find_program
from kitsunox.util.formats import MAX_WALK_BYTES

SNAPSHOT = VersionSnapshot(
    ref=PackageVersionRef(ecosystem="npm", name="x", version="1.0.0"),
    publish=PublishInfo(),
    manifest={},
)
COMMANDS = (
    b'const cp = require("child_process");\n'
    b'module.exports = function run() { return cp.execSync("echo inert"); };\n'
)


def blob(content: bytes) -> list[FileMatch]:
    return list(EncodedBlob().evaluate_text(content.decode()))


def mediums(content: bytes) -> list[str]:
    return [m.explanation for m in blob(content) if m.severity is Severity.MEDIUM]


# --- static.encoded-blob v8 ----------------------------------------------------------------


def test_a_program_after_an_images_end_in_a_data_url_is_an_escalation() -> None:
    """`termtint`'s shape: until v8 the PNG's first bytes explained all of it."""
    (found,) = mediums(svg_with_image(png() + pe(5000)))
    assert "png data that holds a PE program (E1)" in found
    match = next(m for m in blob(svg_with_image(png() + pe(5000))) if m.weight == 3.0)
    assert match.line == 2 and match.rule_version == 8


def test_a_program_far_into_a_data_url_is_found() -> None:
    """Past the 64 KiB a format is told by, behind a real image."""
    assert mediums(svg_with_image(png(300_000) + pe(1000)))


def test_a_program_behind_larger_decoys_is_found(monkeypatch: pytest.MonkeyPatch) -> None:
    """Past the decoded segments, a `data:` image is still searched."""
    monkeypatch.setattr(encoded, "MAX_DECODED_SEGMENTS", 3)
    decoys = b"".join(svg_with_image(png(9000 + i)) for i in range(6))
    (found,) = mediums(decoys + svg_with_image(png() + pe()))
    assert "holds a PE program" in found
    assert not mediums(decoys)
    # ... also as a plain string, and under a media type that doesn't explain it
    program = base64.b64encode(png() + pe())
    assert "png data that holds a PE" in mediums(decoys + b'"' + program + b'"')[0]
    assert "holds a PE" in mediums(decoys + b"data:image/svg+xml;base64," + program)[0]
    assert "to PE program" in mediums(decoys + b'"' + base64.b64encode(pe(3000)) + b'"')[0]


def test_a_script_after_an_images_end_is_an_escalation() -> None:
    (found,) = mediums(svg_with_image(png() + COMMANDS * 3))
    assert "JavaScript code that uses process execution" in found


def test_other_bytes_after_an_images_end_count_as_volume_only() -> None:
    matches = blob(svg_with_image(png() + noise(20_000)))
    assert [m.severity for m in matches] == [Severity.LOW]
    assert "after its end, 20,000 other bytes" in matches[0].explanation


@pytest.mark.parametrize(
    "image",
    [png(), png(50_000), png(50_000) + bytes(9000), png() + noise(MIN_TRAILING - 1), png() + png()],
)
def test_an_ordinary_image_stays_explained(image: bytes) -> None:
    assert blob(svg_with_image(image)) == []


@pytest.mark.parametrize(
    "attributes",
    [
        'id="raster-payload" data-cipher="aes-256-gcm" data-codec="brotli"',
        'data-iv="00112233445566778899aabb"',
        'type="application/chacha20-poly1305"',
    ],
)
def test_encrypted_data_in_an_svgs_metadata_is_medium(attributes: str) -> None:
    """`raster-svg`'s shape (E4)."""
    (found,) = mediums(svg_with_metadata(attributes, noise(20_000)))
    assert "SVG's `<metadata>`" in found and "(E4)" in found


def test_an_svgs_encrypted_data_is_medium_wherever_it_is() -> None:
    data = base64.b64encode(noise(200_000))
    cipher = b'data-cipher="aes-256-gcm"'
    pieces = b"|".join(data[i : i + 9000] for i in range(0, len(data), 9000))
    for body in (
        b"<metadata " + cipher + b">" + b" " * 4200 + data + b"</metadata>",
        b"<metadata " + cipher + b"><!--</metadata>-->" + data + b"</metadata>",
        b"<metadata " + cipher + b">" + pieces + b"</metadata>",
        b"<desc " + cipher + b">" + data + b"</desc>",
        b"<g " + cipher + b' data-x="' + data + b'"/>',
        b"<metadata " + cipher + b"/><text>" + data + b"</text>",
    ):
        (found,) = mediums(b"<?xml version='1.0'?>\n<svg>" + body + b"</svg>")
        assert "beside `data-cipher=" in found and "(E4)" in found
    # a page that has an SVG in it is not one
    page = b"<html><svg/><p " + cipher + b">" + data + b"</p></html>"
    assert not mediums(page)


@pytest.mark.parametrize("magic", [b"\x89PNG\r\n\x1a\n", b"GIF89a", b"wOF2", b"\xff\xd8\xff\xe0"])
def test_a_magic_number_explains_nothing_by_itself(magic: bytes) -> None:
    hidden = magic + noise(200_000)
    for content in (svg_with_image(png() + hidden), svg_with_image(hidden)):
        (match,) = blob(content)
        assert match.severity is Severity.LOW
    assert "(E4)" in mediums(svg_with_metadata('data-cipher="aes-256-gcm"', hidden))[0]
    (match,) = blob(svg_with_image(png() + b"<svg>" + base64.b64encode(hidden)))
    assert match.severity is Severity.LOW


def test_an_image_an_excerpt_cuts_is_still_one() -> None:
    whole = svg_with_image(png(50_000))
    assert blob(whole[:40_000]) == []


def test_much_binary_data_in_an_svgs_metadata_is_medium() -> None:
    """Without the cipher's attributes, which nothing makes an attacker write."""
    (found,) = mediums(svg_with_metadata('id="x"', noise(90_000)))
    assert "that decodes to binary data" in found and "(E4)" in found


@pytest.mark.parametrize(
    "content",
    [
        svg_with_metadata('id="x"', noise(20_000)),  # binary data, but under 100k characters
        svg_with_metadata('id="x"><c2pa:manifest', noise(90_000)),  # content credentials
        svg_with_metadata('id="x"', b'{"version": "1", "encoded": "' + b"a B1 " * 20_000 + b'"}'),
        svg_with_metadata('data-cipher="aes-256-gcm"', noise(2000)),  # under the volume floor
        svg_with_metadata('data-cipher="none"', png(20_000)),  # a picture
        b'<svg><metadata id="x"/><style>' + base64.b64encode(noise(90_000)) + b"</style></svg>",
        b"<svg><metadata>x</metadata><style>" + base64.b64encode(noise(90_000)) + b"</style></svg>",
        b'<metadata data-cipher="aes-256-gcm">' + base64.b64encode(noise(20_000)),  # no SVG
    ],
)
def test_other_metadata_is_not_medium(content: bytes) -> None:
    assert not mediums(content)


# --- static.embedded-program ---------------------------------------------------------------


def run(files: Mapping[str, bytes]) -> list[tuple[str, str, float]]:
    return [
        (str(f.evidence[0].path), f.severity.value, f.weight)
        for f in EmbeddedProgram().evaluate_artifact(SNAPSHOT, files)
    ]


def omitted(path: str, content: bytes, *, text: bool) -> OmittedFile:
    return OmittedFile(
        path=path,
        size=len(content),
        sha256="0" * 64,
        mode=0o644,
        reason="file" if text else "binary",
        head=b"" if text else content[:512],
        program=find_program(content, text=text),
    )


def test_a_program_in_a_file_a_partial_read_left_out() -> None:
    carrier = svg_with_image(png() + pe())
    tree = ArtifactTree(
        files={},
        omitted=(
            omitted("data.json", b'["' + base64.b64encode(elf()) + b'"]', text=True),
            omitted("assets/logo.svg", carrier, text=True),
            omitted("photo.png", png() + pe(), text=False),
            omitted("clean.svg", svg_with_image(png()), text=True),
        ),
    )
    assert run(tree) == [
        ("assets/logo.svg", "high", 5.0),
        ("photo.png", "high", 5.0),
        ("data.json", "medium", 3.0),
    ]
    finding = EmbeddedProgram().evaluate_artifact(SNAPSHOT, tree)[0]
    assert finding.evidence[0].line_start == 2
    assert "a Windows PE program: its header is in base64, at byte" in finding.explanation


def test_a_program_in_the_middle_of_a_kept_file_over_16_mib() -> None:
    """The file rules read such a file's first and last 2 MiB; a walk stops at 16 MiB."""
    half = MAX_WALK_BYTES // 2
    text = b"x" * half + b"\n" + base64.b64encode(pe()) + b"\n" + b" " * half
    image = png(half) + pe() + noise(half)
    files = {
        "a.svg": b"<svg>" + text,
        "a.js": text,
        "a.png": image,
        "a.bin": image[8:],  # generic binary data: not searched
        "small.svg": svg_with_image(png() + pe()),  # `static.encoded-blob` reads it
    }
    assert run(files) == [("a.png", "high", 5.0), ("a.svg", "high", 5.0), ("a.js", "medium", 3.0)]


def test_the_search_is_done_once_per_content() -> None:
    rule = EmbeddedProgram()
    content = b" " * (MAX_WALK_BYTES + 1)
    rule.evaluate_artifact(SNAPSHOT, {"a.txt": content})
    rule.evaluate_artifact(SNAPSHOT, {"b.txt": content})
    assert len(rule._found) == 1


@pytest.mark.parametrize(
    ("path", "head", "expected"),
    [
        ("a.png", png(), True),
        ("a.mp4", noise(100), True),
        ("asset", png(), True),  # no name: by its bytes
        ("a.exe", png(), False),
        ("a.wasm", b"\x00asm\x01\x00\x00\x00", False),
        ("a.zip", b"PK\x03\x04", False),
        ("a.dat", noise(100), False),
        ("a.png", pe(), False),  # a program under an image's name: `static.disguised-file`
    ],
    ids=["png", "mp4", "nameless", "exe", "wasm", "zip", "dat", "disguised"],
)
def test_which_binaries_only_show_something(path: str, head: bytes, expected: bool) -> None:
    assert passive_binary(path, head) is expected
