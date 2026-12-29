"""Decision 0048 end to end: what a partial read finds in, and keeps of, the files it leaves
out, and what Stage 2 reports. The fixtures are `termtint`'s and `raster-svg`'s shapes, built
here with a program's headers and no program."""

from collections.abc import Iterator, Mapping
from dataclasses import replace

import pytest

from conftest import TarEntry, make_tar_gz
from embedded_fixtures import noise, pe, png, svg_with_image, svg_with_metadata
from kitsunox.core.models import (
    Candidate,
    Change,
    Finding,
    PackageBatch,
    PackageVersionRef,
    PublishInfo,
    Severity,
    VersionSnapshot,
)
from kitsunox.core.scoring import score
from kitsunox.ecosystems.npm.rules.artifact import RULES as ARTIFACT_RULES
from kitsunox.rules.static import RULES
from kitsunox.stages.static import (
    PARTIAL_FILE_BYTES,
    PARTIAL_POLICY,
    ContentCache,
    analyse,
    analyse_batch,
)
from kitsunox.util.archive import (
    MAX_EXCERPTS,
    PARTIAL_LIMITS,
    ArtifactTree,
    KeepPolicy,
    stream_tar_gz,
)
from kitsunox.util.excerpt import excerpt_of
from kitsunox.util.partial import pack_partial, policy_fields, read_partial

MIB = 1 << 20
# Stage 2's policy with small limits, so the fixtures stay small.
SMALL = replace(PARTIAL_POLICY, max_file_bytes=MIB, max_kept_bytes=MIB, excerpt_bytes=100_000)
MANIFEST = b'{"name": "x", "version": "1.0.0"}'


def read(files: Mapping[str, bytes], policy: KeepPolicy = SMALL) -> ArtifactTree:
    """What a partial read stores and Stage 2 gets back of a package's `files`."""
    entries = [TarEntry("package/package.json", MANIFEST)]
    entries += [TarEntry(f"package/{path}", content) for path, content in files.items()]
    archive = stream_tar_gz([make_tar_gz(entries)], policy, strip_components=1)
    fields = policy_fields(policy)
    packed = pack_partial(archive, url="u", integrity=None, shasum=None, policy=fields)
    tree = read_partial(packed)
    assert tree == archive.tree()  # nothing found or kept is lost in the stored form
    return tree


def snapshot(version: str) -> VersionSnapshot:
    return VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name="x", version=version),
        publish=PublishInfo(),
        manifest={"name": "x", "version": version},
    )


def stage2(new: ArtifactTree, base: ArtifactTree | None = None) -> tuple[Finding, ...]:
    trees = {"2.0.0": new} | ({"1.0.0": base} if base is not None else {})
    previous = snapshot("1.0.0") if base is not None else None
    batch = PackageBatch(
        ecosystem="npm",
        name="x",
        base=previous,
        versions=(Candidate(change=Change(new=snapshot("2.0.0"), previous=previous)),),
    )
    cache = ContentCache(None, RULES)
    result = analyse_batch(
        batch, lambda s: trees[s.ref.version], cache, artifact_rules=ARTIFACT_RULES
    )
    return result.versions[0].findings


def found(findings: tuple[Finding, ...]) -> set[tuple[str, str]]:
    return {(f.rule_id, f.severity.value) for f in findings if f.severity is not Severity.INFO}


def test_termtints_shape_is_reported() -> None:
    tree = read({"assets/logo.svg": svg_with_image(png() + pe(2 * MIB))})
    (carrier,) = tree.omitted
    assert carrier.reason == "file" and carrier.program is not None
    assert carrier.excerpt is not None and len(carrier.excerpt.first) == 100_000
    findings = stage2(tree)
    assert {("static.embedded-program", "high"), ("static.encoded-blob", "medium")} <= found(
        findings
    )
    assert score(findings) >= 6


def test_raster_svgs_shape_is_reported() -> None:
    attributes = 'id="raster-payload" data-cipher="aes-256-gcm" data-codec="brotli"'
    tree = read({"logo.svg": svg_with_metadata(attributes, noise(2 * MIB))})
    assert tree.omitted[0].program is None  # encrypted: no header to find
    assert ("static.encoded-blob", "medium") in found(stage2(tree))


@pytest.mark.parametrize(
    "carrier",
    [
        svg_with_image(png() + pe()),
        svg_with_metadata('data-cipher="aes-256-gcm"', noise(20_000)),
    ],
)
def test_a_small_carrier_in_a_documentation_path_is_not_lowered(carrier: bytes) -> None:
    tree = ArtifactTree(files={"package.json": MANIFEST, "docs/logo.svg": carrier})
    assert ("static.encoded-blob", "medium") in found(stage2(tree))


def test_a_program_in_the_unread_middle_is_reported() -> None:
    image = png(MIB) + pe(MIB)  # past the first excerpt, before the last
    tree = read({"logo.svg": svg_with_image(image), "photo.jpg": image})
    paths = {f.evidence[0].path for f in stage2(tree) if f.rule_id == "static.embedded-program"}
    assert paths == {"logo.svg", "photo.jpg"}


def test_large_clean_files_are_not_reported() -> None:
    tree = read(
        {
            "logo.svg": svg_with_image(png(2 * MIB)),
            "photo.png": png(2 * MIB),
            "tool.node": pe(2 * MIB),  # a program under a program's name
            "index.js": b'module.exports = require("./tool.node");\n',  # and what runs it
            "data.json": b'{"a": [1, 2, 3]}\n' * 100_000,
        }
    )
    findings = stage2(tree)
    assert found(findings) == {("static.oversized-source", "low")} or not found(findings)
    assert [o.program for o in tree.omitted] == [None] * 4
    (partial,) = [f for f in findings if f.rule_id == "static.partial-read"]
    assert "Of 2 text files over the per-file limit the first and last 2 MiB were read" in (
        partial.explanation
    )


def test_a_program_under_its_own_name_with_nothing_that_runs_it_is_a_drop() -> None:
    """The registry as a file host (decision 0046) in a partial read of policy 5: the program's
    kept head still says what it is, and `static.embedded-program` leaves it to that rule."""
    tree = read({"tool.exe": pe(2 * MIB), "photo.png": png(2 * MIB)})
    assert {o.path for o in tree.omitted} == {"tool.exe", "photo.png"}
    assert found(stage2(tree)) == {("static.binary-drop", "medium")}
    hidden = read({"tool.exe": pe(2 * MIB), "photo.png": png() + pe(2 * MIB)})
    assert found(stage2(hidden)) == {
        ("static.binary-drop", "medium"),
        ("static.embedded-program", "high"),
    }


def test_an_evicted_file_is_searched_too() -> None:
    carrier = svg_with_image(png() + pe(MIB // 2))
    tree = read({"logo.svg": carrier, "index.js": b"var a = 1;\n" * 80_000})
    (evicted,) = tree.omitted
    assert evicted.reason == "budget" and evicted.program is not None and evicted.excerpt is None


NUL_COMMENT = b"<svg><!--" + b"\0" * 7000 + b"-->"
CONTROL_COMMENT = b"<svg><!--" + b"\x01\x02" * 4000 + b"-->"


@pytest.mark.parametrize("start", [NUL_COMMENT, CONTROL_COMMENT])
def test_an_svg_with_an_unprintable_start_is_still_text(start: bytes) -> None:
    """A few KB of NUL or control bytes in a comment made it binary: nothing read or searched it."""
    large = start + svg_with_image(png() + pe(2 * MIB))
    tree = read({"logo.svg": large})
    assert tree.omitted[0].reason == "file" and tree.omitted[0].program is not None
    assert {("static.embedded-program", "high"), ("static.encoded-blob", "medium")} <= found(
        stage2(tree)
    )
    small = {"package.json": MANIFEST, "logo.svg": start + svg_with_image(png() + pe(9000))}
    assert ("static.encoded-blob", "medium") in found(stage2(ArtifactTree(files=small)))
    # kept whole over 16 MiB, its middle searched by the rule
    kept = {
        "package.json": MANIFEST,
        "logo.svg": start + svg_with_image(png(9 * MIB) + pe(8 * MIB)),
    }
    assert ("static.embedded-program", "high") in found(stage2(ArtifactTree(files=kept)))


def test_an_image_under_an_svgs_name_is_searched_in_base64_too() -> None:
    tree = read({"logo.svg": png() + svg_with_image(png() + pe(2 * MIB)), "a.svg": png(2 * MIB)})
    assert [(o.path, o.reason, o.program is not None) for o in tree.omitted] == [
        ("a.svg", "binary", False),
        ("logo.svg", "binary", True),
    ]


def test_filler_before_a_large_script_does_not_use_up_the_excerpts() -> None:
    call = b'new Function("require", "return 1")(require);\n'
    files = {f"a{i:02}.txt": b"%d ab\n" % i * 300_000 for i in range(18)}
    tree = read(files | {"index.js": call + b"var a = 1;\n" * 120_000})
    assert all(o.excerpt is not None for o in tree.omitted)
    assert ("static.function-require", "medium") in found(stage2(tree))


def test_every_file_over_the_limit_of_a_partial_read_has_an_excerpt() -> None:
    most = (PARTIAL_LIMITS.max_total_bytes - 1) // (PARTIAL_POLICY.max_file_bytes + 1)
    assert most < MAX_EXCERPTS


def test_a_repack_of_as_many_files_as_a_read_allows_is_read_back() -> None:
    """Two entries for each excerpted file: 50,000 files, one of them large, packed to more
    entries than the reader took, so no rule read the package."""
    files = {f"f/{i}.js": b"1\n" for i in range(PARTIAL_LIMITS.max_files - 2)}
    tree = read({"big.txt": b"some text\n" * 200_000} | files)
    assert len(tree.files) == PARTIAL_LIMITS.max_files - 1
    # ... and one of nothing but repeated bytes, which deflate shrinks a thousandfold
    assert read(
        {f"{i}.txt": b"a" * (3 * MIB) for i in range(3)} | {"r.bin": noise(100_000)}
    ).omitted


def test_the_excerpts_of_one_read_are_bounded() -> None:
    files = {f"{i}.txt": b"%d\n" % i * 600_000 for i in range(MAX_EXCERPTS + 2)}
    tree = read(files)
    assert sum(o.excerpt is not None for o in tree.omitted) == MAX_EXCERPTS


def test_an_unchanged_or_repeated_excerpt_is_not_new() -> None:
    call = b'new Function("require", "return 1")(require);\n'
    first = read({"big.js": call + b"var a = 1;\n" * 120_000})
    second = read({"big.js": call + b"var a = 2;\n" * 120_000})
    assert ("static.function-require", "medium") in found(stage2(first))
    assert not found(stage2(first, first))
    changed = [f for f in stage2(second, first) if f.rule_id == "static.function-require"]
    assert [f.severity for f in changed] == [Severity.LOW]
    assert "not new in this release" in changed[0].explanation


def test_an_excerpt_gives_the_matches_the_whole_file_would() -> None:
    size = 17 * MIB
    line = b"var a = 1;\n"
    content = line * (size // len(line)) + b'fetch("http://198.51.100.7:8080/c");\n'
    assert analyse(content, source=True) == analyse(excerpt_of(content, 2 * MIB), source=True)


def test_a_policy_without_the_search_lists_a_file_as_before() -> None:
    plain = replace(SMALL, passive=None, excerpt_bytes=0)
    (omitted,) = read({"logo.svg": svg_with_image(png() + pe(2 * MIB))}, plain).omitted
    assert omitted.program is None and omitted.excerpt is None


@pytest.mark.parametrize("shape", ["image", "metadata"])
def test_the_real_limits_at_termtints_size(shape: str) -> None:
    """Stage 2's own policy on a file over 64 MiB, streamed in pieces."""
    assert PARTIAL_POLICY.max_file_bytes == PARTIAL_FILE_BYTES == 64 * MIB
    carrier = (
        svg_with_image(png() + pe() + noise(3000) * 17_000)
        if shape == "image"
        else svg_with_metadata('data-cipher="aes-256-gcm"', noise(3000) * 17_000)
    )
    assert len(carrier) > PARTIAL_FILE_BYTES
    tarball = make_tar_gz([TarEntry("package/logo.svg", carrier)])

    def pieces() -> Iterator[bytes]:
        for start in range(0, len(tarball), 65_536):
            yield tarball[start : start + 65_536]

    tree = stream_tar_gz(pieces(), PARTIAL_POLICY, strip_components=1).tree()
    (omitted,) = tree.omitted
    assert omitted.excerpt is not None and len(omitted.excerpt.first) == 2 * MIB
    assert (omitted.program is not None) == (shape == "image")
    assert ("static.encoded-blob", "medium") in found(stage2(tree))
