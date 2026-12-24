"""Which files loading an npm package runs: its entry points and the package files they load.

`require("pkg")` (or `import`) runs the file `package.json`'s `exports` or `main` names
(`index.js` when it names neither); bundlers also read `module` and a string `browser`.
Every file an entry loads by a constant relative path (`require("./lib/x")`, `import "./y.js"`)
runs too, and so on: `load_sources` follows them up to `LOAD_DEPTH` levels, at most
`MAX_LOAD_FILES` files of at most `MAX_LOAD_BYTES` each. A package the code of those files
loads at module load (`PackageLoad.at_load`) has to be installed the moment the package is
used. The Tailwind-wrapper template (`tailwind-animate-engine@1.0.6`, 2026-11-02) ran
`plugin.js` -> `src/styles.js` -> `src/motion.js`, whose fifth line required its payload.

`bin` scripts are not entries: they run when someone types the command, not when the package
is loaded. Files reached only from tests, examples or a shipped `src/` beside the build are
not reached at all, which is what keeps TypeScript sources, templates and test helpers out.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Final

from kitsunox.ecosystems.npm.install import followed_files, resolve
from kitsunox.util import jsonsafe

LOAD_DEPTH: Final = 8
MAX_LOAD_FILES: Final = 300
MAX_LOAD_BYTES: Final = 4 * 1024 * 1024
DEFAULT_ENTRY: Final = "./index.js"
ENTRY_FIELDS: Final = ("main", "module", "browser")
_TYPES_CONDITIONS: Final = frozenset({"types", "typings"})
_STYLE_CONDITIONS: Final = frozenset({"style", "sass", "less", "stylus"})


def entry_files(
    files: Mapping[str, bytes], code: Mapping[str, str] | None = None
) -> frozenset[str]:
    """The package files the tarball's `package.json` names as what loading it runs. `code`:
    as `install.install_sources` (an entry named `index.css` that runs as code is one)."""
    found = set()
    for specifier in entry_specifiers(files):
        if (path := resolve("", specifier, files, code)) is not None:
            found.add(path)
    return frozenset(found)


def entry_specifiers(files: Mapping[str, bytes], *, root: bool = False) -> tuple[str, ...]:
    """What the tarball's `package.json` names as its entry points, as relative specifiers
    (`./index.js` when it names neither `main` nor `exports`). `root`: only what loading the
    package by its own name runs (`require("pkg")`), not a subpath export
    (`"./styles.css": "./styles.css"`, which a consumer asks for by path, usually as data) or
    a stylesheet condition (`style`, `sass`, `less`, `stylus`)."""
    raw = files.get("package.json")
    try:
        manifest = jsonsafe.loads(raw) if raw is not None else None
    except ValueError:
        manifest = None
    if not isinstance(manifest, dict):
        manifest = {}
    targets = [manifest[f] for f in ENTRY_FIELDS if isinstance(manifest.get(f), str)]
    exports = manifest.get("exports")
    if root and isinstance(exports, Mapping) and any(str(k).startswith(".") for k in exports):
        exports = exports.get(".")
    targets.extend(_export_targets(exports, skip=_STYLE_CONDITIONS if root else frozenset()))
    if not isinstance(manifest.get("main"), str) and "exports" not in manifest:
        targets.append(DEFAULT_ENTRY)
    return tuple(t if t.startswith((".", "/")) else f"./{t}" for t in targets)


def _export_targets(exports: object, *, skip: frozenset[str] = frozenset()) -> Iterator[str]:
    """Each file target of an `exports` value (a string, a list, or a map of subpaths and
    conditions), without type declarations' conditions and `*` patterns, in document order.
    Iterative: a deeply nested `exports` raised `RecursionError` (fix loop F1, K-5)."""
    stack = [exports]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            if "*" not in current:
                yield current
        elif isinstance(current, list):
            stack.extend(reversed(current))
        elif isinstance(current, Mapping):
            stack.extend(
                value
                for key, value in reversed(list(current.items()))
                if key not in _TYPES_CONDITIONS and key not in skip and "*" not in str(key)
            )


def load_sources(
    files: Mapping[str, bytes], code: Mapping[str, str] | None = None
) -> dict[str, bytes]:
    """The entry files and the package files they load, up to `LOAD_DEPTH` levels (each
    followed file at most `MAX_LOAD_BYTES`; an entry is kept whatever its size). `code`: as
    `install.install_sources`."""
    entries = {path: files[path] for path in sorted(entry_files(files, code))}
    followed = followed_files(
        entries,
        files,
        depth=LOAD_DEPTH,
        max_files=MAX_LOAD_FILES,
        max_bytes=MAX_LOAD_BYTES,
        code=code,
    )
    return entries | followed
