"""Stage 2 artifact rule: a file whose name says it is something its bytes are not: a script
or archive under a binary format's name, or a program under a name that isn't a program's.

`pdf-html5-page-flip` 2.0.1 and 2.0.2 (live, 2026-11-10, malicious) shipped
`dist/lib/fonts/fa-solid-400.woff2`: not a font but 1.8 KB of JavaScript that reads cloud, npm,
git and SSH credentials, posts them to a bare IP and installs a crontab `curl | bash`. Nothing
loaded it yet: a dormant payload for a later loader. Stage 2's file rules only saw it as text
in an odd place (one `static.hardcoded-ip`, LOW credential paths), and the follow-on release,
which shipped the same file unchanged, had no Stage 2 finding at all: file rules see only the
contents an update adds.

So this rule reads every file of every version (an `ArtifactRule`, not a file rule): it fires
on a follow-on release that still ships the file.

- **A native program** (ELF, PE with its `PE\\0\\0` header, Mach-O; `util.formats.program_format`)
  under any name that isn't a program's (`native_name`: `.node`, `.so(.N)`, `.dylib`, `.dll`,
  `.exe`, `.elf`, `.bare`, `.wasm`, `.a`, no extension, a version or platform after the last
  dot (`python3.12`, `rg.x86_64`; v6), or any name but a binary format's or a source file's in
  a platform package): HIGH. Until v3 only names claiming a binary format were
  checked, so an ELF named `.js` or `.txt` passed (step 4 W7).
- **A name that claims a binary format** (fonts, images, audio, video, WebAssembly, native
  modules, archives, PDF, generic `.bin`/`.dat`; `CLAIMS`) is classified by its bytes:
  - script text (JavaScript, shell, PowerShell, Python, batch), directly or base64-encoded:
    HIGH when it uses process execution, the network, credentials or dynamic code; MEDIUM
    when another code file of the package names it (a loader); LOW otherwise. Under a
    program's name (`.exe`, `.dll`, `.so`, `.dylib`) a script is the launcher or placeholder
    that platform-binary packages ship (every benign hit on 230,290 live tarballs): INFO,
    unless it reads credentials or builds code at run time;
  - an archive under a font, image or media name: LOW;
  - markup (an SVG named `.png`, an HTML error page saved as a font), a Git LFS pointer, JSON,
    base64 of a binary format, empty files and other plain text: nothing;
  - bytes that are a binary format (the claimed one, or another: a WebP named `.png` is a
    mislabel): nothing. Since v3 a matching magic number alone doesn't clear text: text that
    starts like a format (`GIF89a=1;` then a script, `wOF2/*...*/` then a script) is cleared
    only when the format's structure walks to an end (`util.formats.walk`).

What a real format's file hides after its end or inside it is `static.format-mismatch`'s
(`rules/format_mismatch.py`). The numbers behind the shapes are in `docs/stages/static.md`,
`docs/proposals/precision-round6-T.md` and decision 0033.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity, VersionSnapshot
from kitsunox.core.rules import BaseRule
from kitsunox.rules.partial import omitted_files
from kitsunox.rules.static import (
    DynamicCode,
    EnvHarvest,
    Network,
    NpmPublish,
    ProcessExec,
    SensitivePath,
)
from kitsunox.util import jsonsafe
from kitsunox.util.binary import FORMATS, looks_binary, source_file, without_nul
from kitsunox.util.formats import WALKS, program_format, walk

EXECUTABLES: Final = frozenset({"elf", "pe", "macho"})
# Magic numbers short enough for text to start with (`BM...`, `MZ...`): trusted only when the
# file doesn't read as text, which real bitmaps, programs and MP3 frames never do.
WEAK_MAGIC: Final = frozenset({"bmp", "pe", "mp3", "aac", "eot", "tar"})
ARCHIVES: Final = frozenset({"zip", "gzip", "bzip2", "xz", "7z", "zstd", "rar", "tar", "asar"})
# What each claimed extension's family is called in an explanation, and the formats where an
# archive or executable is expected there (and so is no disguise).
_FONT = "font"
_IMAGE = "image"
_MEDIA = "audio or video file"
CLAIMS: Final[Mapping[str, str]] = {
    **dict.fromkeys(("woff", "woff2", "ttf", "otf", "eot", "ttc"), _FONT),
    **dict.fromkeys(
        ("png", "jpg", "jpeg", "gif", "ico", "cur", "bmp", "webp", "tif", "tiff", "icns"), _IMAGE
    ),
    **dict.fromkeys(("avif", "heic", "psd"), _IMAGE),
    **dict.fromkeys(
        ("mp3", "wav", "ogg", "oga", "opus", "flac", "m4a", "aac", "mid", "midi"), _MEDIA
    ),
    **dict.fromkeys(("mp4", "m4v", "mov", "webm", "mkv", "avi", "ogv", "3gp"), _MEDIA),
    "wasm": "WebAssembly module",
    "pdf": "PDF document",
    **dict.fromkeys(("node", "so", "dylib", "dll", "exe"), "native module or program"),
    **dict.fromkeys(
        ("zip", "gz", "tgz", "bz2", "xz", "7z", "zst", "rar", "tar", "jar", "whl", "nupkg"),
        "archive",
    ),
    **dict.fromkeys(("bin", "dat"), "binary data file"),
}
# Names a native program or library goes by (`native_name`). Step 4 W7: `.elf` (Rust and C
# toolchains' output, `@armuser/linux`) and `.bare` (the Bare runtime's addons) were the 5
# programs the development slices had under other names; `.wasm` is the brief's. Review fix:
# `.pyd` (a Python extension module, a DLL), `.out` (`a.out`, a compiler's default output),
# `.debug` (split debug information, an ELF) and `.bundle` (a macOS loadable bundle).
# Fix loop F6 (K-6): `.a`, a static library (an `ar` archive; a fat Mach-O one too, whose head
# alone a partial read can't tell from a program).
NATIVE_NAMES: Final = frozenset(
    {
        *("node", "so", "dylib", "dll", "exe", "elf", "bare", "wasm", "pyd", "out", "debug"),
        *("bundle", "a"),
    }
)
# Words a program's own name ends with after its last dot (fix loop F6, R6-20 and K-6): a
# version (`python3.12`, Prisma's `query-engine-debian-openssl-3.0.x`) or a platform or
# target (`molnos-run.x86_64`, `esbuild.linux-x64`, `rg.aarch64-unknown-linux-musl`). Each
# `-`-separated part is a number, `x` or one of `PLATFORM_WORDS`.
PLATFORM_WORDS: Final = frozenset(
    {
        *("linux", "darwin", "macos", "osx", "mac", "win32", "win64", "windows", "win"),
        *("freebsd", "openbsd", "netbsd", "sunos", "solaris", "aix", "android", "ios"),
        *("x86_64", "x86", "x64", "amd64", "arm64", "aarch64", "arm", "armhf", "armel"),
        *("armv6", "armv6l", "armv7", "armv7l", "armv8", "i386", "i486", "i586", "i686"),
        *("ia32", "ppc", "ppc64", "ppc64le", "s390x", "riscv64", "mips", "mipsel", "mips64"),
        *("mips64el", "loong64", "loongarch64", "universal", "universal2"),
        *("unknown", "pc", "apple", "none", "gnu", "musl", "glibc", "msvc", "eabi", "eabihf"),
        *("gnueabihf", "musleabihf", "static"),
    }
)
_SHARED_LIBRARY: Final = re.compile(r"\.so(?:\.\d+)+$", re.IGNORECASE)
# Programs and libraries an npm package ships for one platform. A script under such a name is
# the launcher or placeholder shape of packages that put a platform binary there at install
# (`bin/dscode.exe`: `#!/bin/sh echo "Error: dscode native binary not installed."`, replaced by
# `postinstall`; `@vercel/vc-native`'s `bin/vercel.exe`, a Node fallback launcher): 131 of the
# 133 tarballs this rule fired on in 230,290 live ones (2026-11-10), all benign (the other two
# were `pdf-html5-page-flip`'s font). Such a script
# is INFO unless it reads credentials or builds code at run time, which no launcher there did.
# A `.node` file is loaded with `dlopen`, never as a script, so it has no such shape.
PROGRAMS: Final = frozenset({"exe", "dll", "so", "dylib"})
LAUNCHER_ESCALATES: Final = frozenset({"credentials", "dynamic code"})
ARCHIVE_NAMES: Final = frozenset(
    {"zip", "gz", "tgz", "bz2", "xz", "7z", "zst", "rar", "tar", "jar", "whl", "nupkg"}
)
# Where an archive is expected: an archive name may hold any archive format, and generic binary
# data anything.
_EXPECTS_ARCHIVE: Final = ARCHIVE_NAMES | frozenset({"bin", "dat"})

MAX_DECODE_BYTES: Final = 4 * 1024 * 1024

_LFS: Final = re.compile(rb"\s*version https://git-lfs\.github\.com/spec/")
_BASE64: Final = re.compile(rb"[A-Za-z0-9+/=_\-\s]+")
_DATA_URI: Final = re.compile(rb"\s*data:[\w.+/-]+(?:;[\w=.+-]+)*;base64,")

# Script markers: a language counts when at least two different markers of it occur (or a
# shebang names it). Each is linear in the text (review of #6, R6-3, `static.format-mismatch`
# v3 and `static.disguised-file` v5): a line-start marker's indent is `[ \t]*`, not `\s*`
# (which ran across every blank line that follows, from each line start: a PNG's magic number
# and 50,000 newlines took 93 s), and an `import ... from` reads at most 64 possessive words
# (`import ` repeated 20,000 times rescanned the rest of the text from each).
_SHEBANG: Final = re.compile(
    r"\A\s*#!\s*(?:\S*/)?(?:env\s+(?:-\S+\s+)*)?"
    r"(node|nodejs|bash|sh|zsh|dash|ksh|python[\d.]*|pwsh|bun|deno)\b"
)
SCRIPT_MARKERS: Final[Mapping[str, tuple[re.Pattern[str], ...]]] = {
    "JavaScript": (
        re.compile(r"\brequire\s*\(\s*[\"'`]"),
        re.compile(r"\bmodule\.exports\b|\bexports\.\w+\s*="),
        re.compile(r"\b(?:const|let|var)\s+[\w$]+\s*="),
        re.compile(r"\bfunction\b\s*[\w$]*\s*\("),
        re.compile(r"=>"),
        re.compile(
            r"\bimport\s++(?:(?!from\b)[\w${},*]++\s*+){1,64}+from\s*+[\"'`]|\bimport\s*\(\s*[\"'`]"
        ),
        re.compile(r"\bprocess\.(?:env|argv|platform|exit|cwd)\b"),
        re.compile(r"\}\s*\)\s*\(\s*\)|\bawait\s+[\w$]"),
    ),
    "shell": (
        re.compile(r"\b(?:curl|wget)\s+-"),
        re.compile(r"\|\s*(?:ba|z|da)?sh\b"),
        re.compile(r"\bchmod\s+[+0-7]"),
        re.compile(r"^[ \t]*export\s+\w+=", re.MULTILINE),
        re.compile(r"^[ \t]*(?:if\s+\[|fi$|then$|done$)", re.MULTILINE),
        re.compile(r"\$\{?HOME\}?/|\bnohup\b|/dev/null\s+2>&1"),
    ),
    "PowerShell": (
        re.compile(r"\bInvoke-(?:WebRequest|Expression|RestMethod)\b", re.IGNORECASE),
        re.compile(r"\bIEX\b|\bStart-Process\b|\bSet-ItemProperty\b"),
        re.compile(r"\$env:\w+", re.IGNORECASE),
        re.compile(r"New-Object\s+(?:System\.)?Net\.WebClient", re.IGNORECASE),
        re.compile(r"-(?:EncodedCommand|ExecutionPolicy|WindowStyle)\b", re.IGNORECASE),
    ),
    "Python": (
        re.compile(r"^[ \t]*import\s+\w+", re.MULTILINE),
        re.compile(r"^[ \t]*from\s+[\w.]+\s+import\s", re.MULTILINE),
        re.compile(r"^[ \t]*def\s+\w+\s*\(.*\)\s*:", re.MULTILINE),
        re.compile(r"\bsubprocess\.|\bos\.(?:system|popen|environ)\b"),
        re.compile(r"__name__\s*==\s*[\"']__main__[\"']"),
    ),
    "batch": (
        re.compile(r"^[ \t]*@echo\s+off\b", re.MULTILINE | re.IGNORECASE),
        re.compile(r"^[ \t]*set\s+\w+=", re.MULTILINE | re.IGNORECASE),
        re.compile(r"%~dp0|%APPDATA%|%TEMP%", re.IGNORECASE),
        re.compile(r"^[ \t]*(?:start|call)\s+", re.MULTILINE | re.IGNORECASE),
    ),
}
SCRIPT_NAMES: Final = {
    "JavaScript": "JavaScript code",
    "shell": "a shell script",
    "PowerShell": "a PowerShell script",
    "Python": "a Python script",
    "batch": "a Windows batch file",
}
_SHEBANG_LANGUAGE: Final = {
    "node": "JavaScript",
    "nodejs": "JavaScript",
    "bun": "JavaScript",
    "deno": "JavaScript",
    "pwsh": "PowerShell",
}

# What a script can do, for its severity. The JavaScript patterns are Stage 2's own file rules'.
# Each capability's JavaScript forms come first (`JAVASCRIPT_CAPABILITIES`), then the forms of
# the other script languages.
_JS_PROCESS: Final = (
    ProcessExec.pattern,
    re.compile(r"\b(?:execSync|execFileSync|spawnSync|execFile|spawn)\s*\("),
)
_JS_NETWORK: Final = (
    Network.pattern,
    re.compile(r"\bfetch\s*\(|\bXMLHttpRequest\b|\bnew\s+WebSocket\s*\(|\baxios\b"),
    re.compile(r"\b(?:https?|wss?|tcp|ftp)://[\w.-]"),
)
_JS_CREDENTIALS: Final = (
    SensitivePath.pattern,
    EnvHarvest.pattern,
    NpmPublish.pattern,
    re.compile(r"\.ssh/|\bid_(?:rsa|ed25519|ecdsa)\b|\.netrc\b|\.pypirc\b"),
    re.compile(r"process\.env\.[\w$]*(?:TOKEN|SECRET|PASSWORD|API_KEY|ACCESS_KEY)\b"),
)
_JS_DYNAMIC: Final = (DynamicCode.pattern,)
CAPABILITIES: Final[Mapping[str, tuple[re.Pattern[str], ...]]] = {
    "process execution": (
        *_JS_PROCESS,
        re.compile(r"\|\s*(?:ba|z|da)?sh\b|\bcrontab\b|\bnohup\b"),
        re.compile(r"\bsubprocess\.|\bos\.(?:system|popen)\s*\("),
        re.compile(r"\bStart-Process\b|\bInvoke-Expression\b|\bIEX\b", re.IGNORECASE),
        re.compile(r"\bpowershell(?:\.exe)?\s+-|\bcmd(?:\.exe)?\s+/c\b", re.IGNORECASE),
    ),
    "network": (
        *_JS_NETWORK,
        re.compile(r"\b(?:curl|wget)\s"),
        re.compile(
            r"\bInvoke-(?:WebRequest|RestMethod)\b|Net\.WebClient|\burllib\b|\brequests\.(?:get|post)\b"
            r"|\bsocket\.(?:socket|create_connection)\b",
            re.IGNORECASE,
        ),
    ),
    "credentials": (
        *_JS_CREDENTIALS,
        re.compile(r"\bos\.environ\b|\$env:\w*(?:TOKEN|SECRET|KEY)\b", re.IGNORECASE),
    ),
    "dynamic code": _JS_DYNAMIC,
}
# Only the JavaScript forms (step 4 W9, `static.encoded-blob`): in minified JavaScript the
# shell forms match code (`e|sh` is `| sh` to them; `@next2d/core`'s inline web worker).
JAVASCRIPT_CAPABILITIES: Final[Mapping[str, tuple[re.Pattern[str], ...]]] = {
    "process execution": _JS_PROCESS,
    "network": _JS_NETWORK,
    "credentials": _JS_CREDENTIALS,
    "dynamic code": _JS_DYNAMIC,
}

# Where a reference to the file means something loads it: code files and manifests, not
# stylesheets or markup (a font named in CSS is a font being used).
_CODE_FILE: Final = re.compile(
    r"(?:\.(?:[cm]?[jt]sx?|sh|bash|zsh|ps1|psm1|py|bat|cmd|vbs)|(?:^|/)package\.json)$",
    re.IGNORECASE,
)
MAX_FINDINGS: Final = 5
SNIPPET_CHARS: Final = 160


@dataclass(frozen=True)
class Disguise:
    """What a disguised file holds: `kind` is `executable`, `script` or `archive`; `what` names
    it (`JavaScript`, `ELF executable`); `capabilities` what a script uses (name, first match);
    `encoded` whether the script was base64 text; `snippet` the evidence."""

    kind: str
    what: str
    snippet: str
    capabilities: tuple[tuple[str, str], ...] = ()
    encoded: bool = False


def extension(path: str) -> str | None:
    name = path.rsplit("/", 1)[-1]
    if "." not in name.lstrip("."):
        return None
    return name.rsplit(".", 1)[-1].lower()


def detect_format(content: bytes, *, binary: bool = False) -> str | None:
    """The binary format `content` starts like, or None. `binary`: the content is known not
    to read as text (a partial read's head of a binary file), so weak magic is trusted."""
    for name, signatures in FORMATS.items():
        for offset, magic in signatures:
            if content[offset : offset + len(magic)] == magic:
                if name in WEAK_MAGIC and not binary and _text(content) is not None:
                    continue
                return name
    if b"%PDF" in content[:1024]:
        return "pdf"
    return None


def _text(content: bytes) -> str | None:
    """`content` as text, its NUL bytes as spaces, or None when it reads as binary: a binary
    format's magic number or under 70% printable in its head (`util.binary.looks_binary`;
    until v2 one NUL byte in the head, or over 2% other control bytes, made it binary), or
    invalid UTF-8 past the head."""
    if looks_binary(content):
        return None
    text = without_nul(content).decode("utf-8", errors="replace")
    if text.count("�") > max(8, len(text) // 100):
        return None
    return text


def script_language(text: str) -> str | None:
    """The script language `text` is written in, by its markers, or None."""
    if shebang := _SHEBANG.match(text):
        word = shebang.group(1)
        return _SHEBANG_LANGUAGE.get(word, "Python" if word.startswith("python") else "shell")
    best: tuple[int, str] | None = None
    for language, markers in SCRIPT_MARKERS.items():
        hits = sum(1 for marker in markers if marker.search(text))
        if hits >= 2 and (best is None or hits > best[0]):
            best = (hits, language)
    return best[1] if best else None


_DYNAMIC: Final = DynamicCode()


def _first(pattern: re.Pattern[str], text: str) -> re.Match[str] | None:
    """`pattern`'s first match in `text` that counts: for `static.dynamic-code`'s pattern, one
    its rule accepts (`Function("return this")`, the global-object lookup of bundlers'
    runtimes, is no dynamic code; review fix: E1 escalated an inline worker on it)."""
    if pattern is not DynamicCode.pattern:
        return pattern.search(text)
    return next((m for m in pattern.finditer(text) if _DYNAMIC.accept(m)), None)


def capabilities(
    text: str, patterns_by_name: Mapping[str, tuple[re.Pattern[str], ...]] = CAPABILITIES
) -> tuple[tuple[str, str], ...]:
    """What `text` uses (by `patterns_by_name`, every language's forms by default), each with
    the first match as evidence."""
    out = []
    for name, patterns in patterns_by_name.items():
        found = [m for p in patterns if (m := _first(p, text))]
        if found:
            first = min(found, key=lambda m: m.start())
            out.append((name, first.group(0)[:80]))
    return tuple(out)


def _snippet(text: str) -> str:
    flat = " ".join(text[: SNIPPET_CHARS * 4].split())
    return flat[:SNIPPET_CHARS] + ("..." if len(flat) > SNIPPET_CHARS else "")


def _decoded(content: bytes) -> bytes | None:
    """`content` decoded, when it is base64 text (optionally a `data:` URI) and long enough to
    hold something."""
    if len(content) > MAX_DECODE_BYTES:
        return None
    body = content
    if uri := _DATA_URI.match(body):
        body = body[uri.end() :]
    if len(body.strip()) < 16 or not _BASE64.fullmatch(body):
        return None
    compact = re.sub(rb"\s+", b"", body).replace(b"-", b"+").replace(b"_", b"/")
    try:
        return base64.b64decode(compact + b"=" * (-len(compact) % 4), validate=True)
    except binascii.Error, ValueError:
        return None


def _script(text: str, *, encoded: bool = False) -> Disguise | None:
    language = script_language(text)
    if language is None:
        return None
    return Disguise(
        kind="script",
        what=language,
        snippet=_snippet(text),
        capabilities=capabilities(text),
        encoded=encoded,
    )


def native_name(path: str, *, platform: bool = False) -> bool:
    """Whether `path` is a name a native program or library goes by: a native extension
    (`NATIVE_NAMES`, `.so.N`), no extension (a program's own name, `bin/esbuild`,
    `vendor/ripgrep/linux-x64/rg`; step 4 W7: 82 such programs outside `bin/` in 49 of the
    11,677 development-slice tarballs), an extension that is a version or a platform
    (`program_suffix`, v6), or, in a `platform` package (one built for some
    platforms only), any name that doesn't claim a binary format or a source file."""
    ext = extension(path)
    if ext is None or ext in NATIVE_NAMES or _SHARED_LIBRARY.search(path):
        return True
    if program_suffix(ext):
        return True
    return platform and ext not in CLAIMS and not source_file(path)


def program_suffix(ext: str) -> bool:
    """Whether an extension is part of a program's own name (`PLATFORM_WORDS`): a version
    (`3.12`, `3.0.x`) or a platform (`x86_64`, `linux-x64`), not a file type."""
    return all(
        (part.isascii() and part.isdigit()) or part == "x" or part in PLATFORM_WORDS
        for part in ext.split("-")
    )


def _program(found: str, content: bytes) -> Disguise:
    what = {"elf": "ELF", "pe": "Windows PE", "macho": "Mach-O"}[found]
    return Disguise(kind="executable", what=f"{what} executable", snippet=content[:16].hex())


def _structured(found: str, content: bytes) -> bool:
    """Whether `content`'s structure, as the format `found` it starts like, walks to an end."""
    walked = walk(content, found) if found in WALKS else None
    return walked is not None and walked.end is not None


def script_in(content: bytes) -> Disguise | None:
    """The script `content` is, read as text or as base64 text, or None (binary, or text that
    isn't a script). Markup and JSON aren't set apart: a script after a format's end, or in
    its bytes, is one wherever it starts (`static.format-mismatch`)."""
    text = _text(content)
    if text is None:
        return None
    if (decoded := _decoded(content)) is not None:
        inner = _text(decoded)
        return None if inner is None else _script(inner, encoded=True)
    return _script(text)


def disguise(ext: str | None, content: bytes, *, native: bool = False) -> Disguise | None:
    """What `content` hides under the extension `ext` (None: no extension), or None when it is
    no disguise. `native`: the name is a native program's (`native_name`). A program under
    another name is one, whatever the name; under a name that claims a binary format
    (`CLAIMS`), so is an archive or text that is a script, unless the text walks as the format
    it starts like. Under any other name, only a program is."""
    program = program_format(content)
    if program is not None:
        return None if native else _program(program, content)
    if ext is None or ext not in CLAIMS:
        return None
    found = detect_format(content)
    if found in ARCHIVES:
        return _archive(ext, found, content)
    text = _text(content)
    if text is None:
        return None  # binary: the claimed format, another one (a mislabel) or one not known here
    if found is not None and _structured(found, content):
        return None  # text that is the format it starts like (an uncompressed PDF)
    stripped = text.lstrip("\ufeff \t\r\n")
    if not stripped or stripped.startswith("<") or _LFS.match(content):
        return None  # empty, markup (SVG, HTML), a Git LFS pointer
    if (decoded := _decoded(content)) is not None:
        inner = _text(decoded)
        if detect_format(decoded) is not None or inner is None:
            return None  # base64 of a binary file
        return _script(inner, encoded=True)
    if stripped[0] in "{[":
        try:
            jsonsafe.loads(stripped)
        except ValueError:
            pass
        else:
            return None
    return _script(text)


def _archive(ext: str, found: str, content: bytes) -> Disguise | None:
    """An archive (`found`) under the extension `ext`: a disguise under a font, image or media
    name."""
    if ext in _EXPECTS_ARCHIVE or CLAIMS[ext] not in (_FONT, _IMAGE, _MEDIA):
        return None
    return Disguise(kind="archive", what=f"{found} archive", snippet=content[:16].hex())


def head_disguise(ext: str | None, head: bytes, *, native: bool = False) -> Disguise | None:
    """`disguise` for a binary file a partial read only kept the head of (decision 0021): a
    program under a name that isn't a program's, or an archive under another format's name. A
    binary file is never a script, so nothing else can be one."""
    program = program_format(head, head=True)
    if program is not None:
        return None if native else _program(program, head)
    if ext is None or ext not in CLAIMS:
        return None
    found = detect_format(head, binary=True)
    return _archive(ext, found, head) if found in ARCHIVES else None


def _referenced_by(path: str, files: Mapping[str, bytes]) -> str | None:
    """The first code file of the package that names `path`'s file name."""
    name = path.rsplit("/", 1)[-1].encode()
    for other in sorted(files):
        if other != path and _CODE_FILE.search(other) and name in files[other]:
            return other
    return None


class DisguisedFile(BaseRule):
    """A file whose name says it is something its bytes are not: a script or an archive under a
    binary format's name, or a program under a name that isn't a program's.

    v2 (step 4 W3, 2026-12-18): one NUL byte no longer makes a file binary (`_text`): a script
    under a font's name with a NUL byte in its first 8 KB (`/*\\0*/` at the top) read as
    binary and so as no disguise. A file is binary by a binary format's magic number or under
    70% printable in its first 8 KB (`util.binary.looks_binary`), which also replaces v1's
    "over 2% control bytes".

    v3 (step 4 W7, 2026-12-18, decision 0033): every file is checked for a program, not only
    names in `CLAIMS` (an ELF named `.js` or `.txt` passed); a program is told by its header
    (`util.formats.program_format`: a PE needs its `PE\\0\\0` header, a fat Mach-O a small
    architecture count, so a Java `.class` file isn't one) and is HIGH under any name but a
    program's (`native_name`; `.bin` and `.dat` no longer are one); and a matching magic number
    no longer clears text under a binary format's name: only a structure that walks to an end
    does (`GIF89a=1;` or `wOF2/*...*/` and then a script was a GIF or a font). `platform` says
    whether a version is a platform package (npm: `os` or `cpu` in its manifest).

    v4 (step 4 review fixes): an object file or a core dump is no program (ELF `e_type`
    `ET_REL`/`ET_CORE`, Mach-O object, core and dSYM files: node-gyp's
    `build/Release/obj.target/**/*.o` leftovers were HIGH on every release); `.pyd`, `.out`
    (`a.out`), `.debug` and `.bundle` are native names; and a script's "dynamic code" leaves out
    the `Function("return this")` global lookup, as `static.dynamic-code` does.

    v5 (fix loop F1, 2026-12-24): the script markers are linear (`SCRIPT_MARKERS`: line-start
    markers indent with `[ \\t]*`, `import ... from` reads at most 64 words), and a file of
    JSON nested past what Python's parser follows (`[` x 100,000 under a claimed binary name
    raised `RecursionError`, K-5) is read as JSON by `util.jsonsafe`.

    v6 (fix loop F6, 2026-12-24, R6-20 and K-6): a program's own name may end in a version or a
    platform (`program_suffix`: `python3.12`, Prisma's `query-engine-debian-openssl-3.0.x`,
    `molnos-run.x86_64`, `esbuild.linux-x64`), and `.a` (a static library) is a native name;
    a fat Mach-O whose slices are all static libraries or object files is no program
    (`util.formats.program_format`; `@bipopush/react-native`'s fat `.a` was HIGH). An archive
    under an image's or a font's name is still LOW here; what follows its end is
    `static.format-mismatch`'s since its v4."""

    id = "static.disguised-file"
    version = 6
    severity = Severity.HIGH
    weight = 5.0
    title = "File disguised as another type"

    def __init__(self, platform: Callable[[VersionSnapshot], bool] | None = None) -> None:
        self.platform = platform

    def evaluate_artifact(
        self, snapshot: VersionSnapshot, files: Mapping[str, bytes]
    ) -> Sequence[Finding]:
        platform = self.platform is not None and self.platform(snapshot)
        found: list[Finding] = []
        for path in sorted(files):
            ext = extension(path)
            what = disguise(ext, files[path], native=native_name(path, platform=platform))
            if what is not None:
                found.append(self._finding(path, ext, what, files))
        for omitted in omitted_files(files):
            if omitted.reason != "binary":
                continue
            ext = extension(omitted.path)
            native = native_name(omitted.path, platform=platform)
            what = head_disguise(ext, omitted.head, native=native)
            if what is not None:
                found.append(self._finding(omitted.path, ext, what, files))
        found.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
        return found[:MAX_FINDINGS]

    def _finding(
        self, path: str, ext: str | None, what: Disguise, files: Mapping[str, bytes]
    ) -> Finding:
        claim = f"`{path}` is named {_named(ext)}, but it is"
        evidence = [
            Evidence(kind=EvidenceKind.FILE_SPAN, path=path, line_start=1, snippet=what.snippet)
        ]
        if what.kind != "script":
            severity = Severity.HIGH if what.kind == "executable" else Severity.LOW
            return self.finding(
                f"{claim} a {what.what}.", *evidence, severity=severity, weight=WEIGHTS[severity]
            )
        holds = f"{SCRIPT_NAMES[what.what]}{' (base64-encoded)' if what.encoded else ''}"
        uses = ", ".join(f"{name} (`{hit}`)" for name, hit in what.capabilities)
        uses = f" that uses {uses}" if uses else ""
        loader = _referenced_by(path, files)
        if loader is not None:
            evidence.append(Evidence(kind=EvidenceKind.FILE_SPAN, path=loader))
            loaded = f" `{loader}` names it."
        else:
            loaded = UNLOADED_NOTE
        # A script is a disguise only under a binary format's name, so `ext` is one.
        severity = script_severity(ext or "", what, loaded=loader is not None)
        if severity is Severity.INFO:
            loaded += LAUNCHER_NOTE
        return self.finding(
            f"{claim} {holds}{uses}.{loaded}",
            *evidence,
            severity=severity,
            weight=WEIGHTS[severity],
        )


def _named(ext: str | None) -> str:
    """What a name says a file is, for an explanation (a name without an extension is a
    program's, so never explained)."""
    if ext is not None and ext in CLAIMS:
        return f"as a {CLAIMS[ext]} (`.{ext}`)"
    return f"`.{ext}`, not as a program"


SEVERITY_ORDER: Final = (Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)
WEIGHTS: Final = {Severity.HIGH: 5.0, Severity.MEDIUM: 3.0, Severity.LOW: 1.0, Severity.INFO: 0.0}
UNLOADED_NOTE: Final = (
    " No code file of the package names it: it may be a payload for a later loader."
)
LAUNCHER_NOTE: Final = (
    " A script in place of a platform program is the launcher or placeholder shape of packages"
    " that put the real binary there at install; it reads no credentials and builds no code."
)


def script_severity(ext: str, what: Disguise, *, loaded: bool) -> Severity:
    """HIGH for a script that uses process execution, the network, credentials or dynamic code;
    MEDIUM for one a code file names (a loader); LOW otherwise. Under a program's name
    (`PROGRAMS`), INFO unless it reads credentials or builds code (`LAUNCHER_ESCALATES`)."""
    names = {name for name, _ in what.capabilities}
    if ext in PROGRAMS:
        return Severity.HIGH if names & LAUNCHER_ESCALATES else Severity.INFO
    if names:
        return Severity.HIGH
    return Severity.MEDIUM if loaded else Severity.LOW
