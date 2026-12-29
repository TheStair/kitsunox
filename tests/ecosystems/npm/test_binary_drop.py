"""`static.binary-drop` (step 4 M4, decision 0046) on inert fixtures in the shape of
`@cynb666/taffy-ver` 1.0.8 (MAL-2026-22214): a Windows program's header and a `ver.txt`. The
headers are a few dozen bytes; nothing could run them."""

import json
from typing import Any

import pytest

from kitsunox.core.models import PackageVersionRef, PublishInfo, Severity, VersionSnapshot
from kitsunox.ecosystems.npm.rules.artifact import RULES as ARTIFACT_RULES
from kitsunox.ecosystems.npm.rules.binary_drop import BinaryDrop, drop_programs
from kitsunox.util.archive import ArtifactTree, OmittedFile

RULE = BinaryDrop()
# A PE program (characteristics 0x0102: executable, 32-bit), a DLL, an ELF executable.
EXE = (
    b"MZ" + bytes(0x3A) + (0x40).to_bytes(4, "little") + b"PE\x00\x00" + bytes(18)
    + (0x0102).to_bytes(2, "little") + bytes(64)
)  # fmt: skip
DLL = (
    b"MZ" + bytes(0x3A) + (0x40).to_bytes(4, "little") + b"PE\x00\x00" + bytes(18)
    + (0x2102).to_bytes(2, "little") + bytes(64)
)  # fmt: skip
ELF = (
    b"\x7fELF\x02\x01\x01" + bytes(9) + (2).to_bytes(2, "little") + bytes(14)
    + (64).to_bytes(8, "little") + bytes(14) + (56).to_bytes(2, "little")
    + (1).to_bytes(2, "little") + bytes(6) + (1).to_bytes(4, "little") + bytes(52)
)  # fmt: skip
VER = b"ver=7\nfile=taffy_v7.exe\nsha256=1b66\nblob=4a5a19500a05045002040e546b5f5a5e\n"


def snap(name: str = "@cynb666/taffy-ver", **manifest: Any) -> VersionSnapshot:
    return VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name=name, version="1.0.8"),
        publish=PublishInfo(),
        manifest={"name": name, "version": "1.0.8", **manifest},
    )


def tree(**extra: bytes) -> dict[str, bytes]:
    files = {
        "package.json": json.dumps({"name": "@cynb666/taffy-ver", "files": ["ver.txt"]}).encode(),
        "taffy_v7.exe": EXE,
        "ver.txt": VER,
    }
    files.update({path.replace("__", "/").replace("_dot_", "."): v for path, v in extra.items()})
    return files


def fires(snapshot: VersionSnapshot, files: dict[str, bytes]) -> bool:
    return bool(RULE.evaluate_artifact(snapshot, files))


def test_registered_as_an_artifact_rule() -> None:
    assert any(rule.id == "static.binary-drop" for rule in ARTIFACT_RULES)


def test_fires_on_the_taffy_shape() -> None:
    (finding,) = RULE.evaluate_artifact(snap(description="launcher exe"), tree())
    assert finding.severity is Severity.MEDIUM and finding.weight == 3.0
    (evidence,) = finding.evidence
    assert evidence.path == "taffy_v7.exe"
    assert evidence.snippet == f"[pe program, {len(EXE)} bytes]"


def test_by_header_not_name() -> None:
    files = tree()
    files["update.dat"] = files.pop("taffy_v7.exe")
    assert fires(snap(), files)  # a program under any name
    files = tree()
    files["bin_v7"] = files.pop("taffy_v7.exe")
    assert fires(snap(), files)  # a program with no extension, by its header
    files = tree()
    files["taffy_v7.exe"] = b"not a program"
    assert not fires(snap(), files)


def test_libraries_and_docs_beside_the_program() -> None:
    assert fires(snap(), tree(helper_dot_dll=DLL, README_dot_md=b"# x", LICENSE=b"MIT"))
    assert fires(snap(), tree(linux__runner=ELF))


def test_only_libraries_is_no_drop() -> None:
    files = tree()
    del files["taffy_v7.exe"]
    files["taffy_v7.dll"] = DLL
    assert drop_programs([(p, len(c), c, True) for p, c in files.items()]) == []


@pytest.mark.parametrize(
    "extra",
    [
        {"index_dot_js": b"module.exports = 1"},
        {"main_dot_mjs": b"export {}"},
        {"run_dot_sh": b"echo"},
        {"install_dot_ps1": b"Start-Process"},
        {"start": b"#!/bin/sh\n./taffy_v7.exe\n"},
        {"go_dot_txt": b"@echo off\r\ntaffy_v7.exe\r\n"},
        {"addon_dot_node": b"x"},
    ],
)
def test_not_with_code_or_a_script(extra: dict[str, bytes]) -> None:
    assert not fires(snap(), tree(**extra))


def test_opaque_data_beside_the_program() -> None:
    """`@tfnb666/taffy-ver@1.0.34`: `taffy_dll_<hex>.tfp`, an encrypted payload (`TFPAY1`)."""
    assert fires(snap(), tree(taffy_dll_df5e_dot_tfp=b"TFPAY1\x00\x00\x9f\xf7S\x81"))
    assert fires(snap(), tree(icon_dot_png=b"\x89PNG\r\n\x1a\n", payload=b"\x00\x01"))


@pytest.mark.parametrize(
    "manifest",
    [
        {"os": ["win32"]},
        {"cpu": ["x64"]},
        {"bin": {"taffy": "taffy_v7.exe"}},
        {"directories": {"bin": "."}},
        {"scripts": {"postinstall": "taffy_v7.exe"}},
    ],
)
def test_not_when_the_manifest_runs_it_or_names_a_platform(manifest: dict[str, Any]) -> None:
    assert not fires(snap(**manifest), tree())


def test_the_tarballs_own_manifest_counts_too() -> None:
    files = tree()
    files["package.json"] = json.dumps({"name": "x", "os": ["win32"]}).encode()
    assert not fires(snap(), files)


def test_a_platform_name_alone_is_not_believed() -> None:
    """Every platform-named drop shape on the replay copy also declared `os`/`cpu` or `bin`."""
    assert fires(snap(name="@scope/tool-win32-x64"), tree())


def test_not_a_bundle_of_programs_for_several_platforms() -> None:
    """`concos-mcp-shim@1.0.0`: a parent's programs for six platforms, by directory."""
    files = tree()
    del files["taffy_v7.exe"]
    files["bin/darwin-arm64/shim"] = ELF
    files["bin/win32-x64/shim.exe"] = EXE
    assert not fires(snap(), files)


def test_one_platform_directory_or_an_unnamed_program_is_no_bundle() -> None:
    files = tree()
    files["bin/win32-x64/shim.exe"] = EXE  # beside the root program, which names none
    assert fires(snap(), files)
    del files["taffy_v7.exe"]
    files["bin/win32-x64/other.exe"] = EXE
    assert fires(snap(), files)  # two programs, one platform


def test_a_description_is_not_believed() -> None:
    assert fires(snap(description="Platform binary for @scope/tool (win32-x64)"), tree())


def test_a_partial_reads_kept_head() -> None:
    files = tree()
    head = files.pop("taffy_v7.exe")
    partial = ArtifactTree(
        files=files,
        omitted=(
            OmittedFile(
                path="taffy_v7.exe", size=6_655_681, sha256="0" * 64, mode=0o644,
                reason="binary", head=head,
            ),
        ),
    )  # fmt: skip
    (finding,) = RULE.evaluate_artifact(snap(), partial)
    assert finding.evidence[0].snippet == "[pe program, 6655681 bytes]"
