"""npm's keys for the link store (step 4 W23, decision 0037; `stages/links.py`).

- **Account keys** (`account_keys`, Stage 1): the publisher (`_npmUser.name`), unless the
  release was published by trusted publishing (the "publisher" is then a CI identity such as
  `GitHub Actions`, shared by most of the registry), and the normalised e-mail addresses of
  the publisher and the maintainers (`normalise_email`: lower case, `+tag` dropped, dots
  dropped from Gmail local parts; no-reply, OIDC and npm's own addresses left out). npm's own
  accounts (`npm`, the security holder's publisher) never key anything.
- **Role files** (`role_files`, Stage 3): what npm runs or loads first, from the tarball's
  `package.json`: the files an install hook (or `binding.gyp`) names, the root entry points
  (`main`, `module`, `browser`, the root export; `./index.js` when nothing is named) and the
  `bin` targets.
- **File keys** (`file_keys`): each role file that is new or changed against the previous
  release's same path, with its fingerprints (`util.sketch`) when it has at least
  `sketch.MIN_TOKENS` tokens, and the strong endpoints it names (`links.endpoint_keys`); plus
  the endpoints of the hook command lines themselves, under `package.json`. A changed file
  whose path the previous release had also carries that file's keys and publish time
  (`links.PriorKeys`, fix loop F8, U9-4): the package's own history, for the first-owner
  test.
"""

from __future__ import annotations

import posixpath
import threading
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Final

from kitsunox.core.models import Change, VersionSnapshot
from kitsunox.ecosystems.npm.entry import entry_specifiers
from kitsunox.ecosystems.npm.install import (
    install_commands,
    install_entry_files,
    package_path,
    resolve,
)
from kitsunox.ecosystems.npm.packument import is_registry_placeholder
from kitsunox.stages.links import (
    NEW_PACKAGE_DAYS,
    FileKeys,
    PriorKeys,
    ReleaseKeys,
    endpoint_keys,
)
from kitsunox.util import jsonsafe
from kitsunox.util.content_memo import ContentMemo, small_texts
from kitsunox.util.hashing import sha256_hex
from kitsunox.util.sketch import CodeSketch, sketch

NPM_ACCOUNTS: Final = frozenset({"npm", "npm-support", "npmjs", "npm-security"})
_GMAIL: Final = frozenset({"gmail.com", "googlemail.com"})
HOOKS_PATH: Final = "package.json"


def normalise_email(raw: object) -> str | None:
    """An e-mail address as a key, or None for none, a no-reply or OIDC address, or npm's."""
    if not isinstance(raw, str):
        return None
    text = raw.strip().lower()
    local, at, domain = text.rpartition("@")
    if not at or not local or "." not in domain or any(c.isspace() for c in text):
        return None
    if "noreply" in text or "no-reply" in text or domain.endswith("npmjs.com"):
        return None
    local = local.split("+", 1)[0]
    if domain in _GMAIL:
        local, domain = local.replace(".", ""), "gmail.com"
    return f"{local}@{domain}" if local else None


def _dict(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def account_keys(snapshot: VersionSnapshot) -> tuple[tuple[str, str], ...]:
    """The release's account keys, (kind, value), sorted (see the module docstring)."""
    keys: set[tuple[str, str]] = set()
    trusted = snapshot.publish.trusted_publisher is not None
    publisher = snapshot.publish.publisher
    user = _dict(snapshot.manifest.get("_npmUser"))
    if not trusted and publisher and publisher.lower() not in NPM_ACCOUNTS:
        keys.add(("publisher", publisher.lower()))
        if email := normalise_email(user.get("email")):
            keys.add(("email", email))
    maintainers = snapshot.manifest.get("maintainers")
    for entry in maintainers if isinstance(maintainers, list) else []:
        item = _dict(entry)
        name = item.get("name")
        if isinstance(name, str) and name.lower() in NPM_ACCOUNTS:
            continue
        if email := normalise_email(item.get("email")):
            keys.add(("email", email))
    return tuple(sorted(keys))


def new_like(change: Change, first_release: datetime | None) -> bool:
    """A first release, or a package first released at most `NEW_PACKAGE_DAYS` before it."""
    if change.previous is None:
        return True
    published = change.new.publish.published_at
    if first_release is None or published is None:
        return False
    return published - first_release <= timedelta(days=NEW_PACKAGE_DAYS)


def release_keys(
    change: Change, *, seen_at: datetime, run_id: str | None, first_release: datetime | None
) -> ReleaseKeys | None:
    """What Stage 1 records of a release; None without a publish time, and for a registry
    placeholder (`0.0.1-security`, `0.0.0-stage`: the registry made it, it holds nothing, and
    a staged package's placeholder would otherwise link to its own real release's siblings)."""
    published = change.new.publish.published_at
    if published is None or is_registry_placeholder(change.new):
        return None
    return ReleaseKeys(
        package=change.new.ref.name,
        version=change.new.ref.version,
        published_at=published,
        seen_at=seen_at,
        run_id=run_id,
        new_like=new_like(change, first_release),
        accounts=account_keys(change.new),
    )


def _manifest(tree: Mapping[str, bytes]) -> Mapping[str, Any]:
    raw = tree.get("package.json")
    try:
        parsed = jsonsafe.loads(raw) if raw is not None else None
    except ValueError:
        return {}
    return parsed if isinstance(parsed, Mapping) else {}


def role_files(tree: Mapping[str, bytes]) -> dict[str, str]:
    """path -> role (`install`, `main`, `bin`; the first that applies) of the files npm runs or
    loads first."""
    roles: dict[str, str] = {}
    for path in sorted(install_entry_files(tree)):
        roles.setdefault(path, "install")
    for specifier in entry_specifiers(tree, root=True):
        if (entry := resolve("", specifier, tree)) is not None:
            roles.setdefault(entry, "main")
    bins = _manifest(tree).get("bin")
    targets = [bins] if isinstance(bins, str) else list(_dict(bins).values())
    for target in targets:
        if not isinstance(target, str):
            continue
        named = posixpath.normpath(package_path(target.strip()))
        if named in tree:
            roles.setdefault(named, "bin")
        elif (found := resolve("", f"./{named}", tree)) is not None:
            roles.setdefault(found, "bin")
    return roles


def role_hashes(tree: Mapping[str, bytes]) -> dict[str, str]:
    """path -> SHA-256 of each role file: what `file_keys` compares with a later release."""
    return {path: sha256_hex(tree[path]) for path in role_files(tree)}


@dataclass(frozen=True, slots=True)
class RoleBase:
    """A release as a later release's base (`role_base`): its role files' hashes and hook
    lines' hash (`hooks_hash`), and (fix loop F8, U9-4) each role file's keys with the
    release's publish time (`prior`, empty without one)."""

    hashes: Mapping[str, str]
    prior: Mapping[str, PriorKeys] = field(default_factory=dict)


Fingerprints = tuple[CodeSketch, tuple[tuple[str, str], ...]]
# A changed role file is fingerprinted as the version's own and again as the next version's
# base, and an unchanged one in every version of the batch (a sixth of a warm Stage 3).
_FINGERPRINTS: Final[ContentMemo[Fingerprints]] = ContentMemo(
    keep=lambda found: small_texts(text for endpoint in found[1] for text in endpoint)
)


def _fingerprints(content: bytes) -> Fingerprints:
    """A role file's sketch and strong endpoints."""
    return _FINGERPRINTS.get(content, lambda: (sketch(content), endpoint_keys(content)))


def role_base(snapshot: VersionSnapshot | None, tree: Mapping[str, bytes]) -> RoleBase:
    """`tree` (the release `snapshot`) as a later release's base."""
    published = snapshot.publish.published_at if snapshot is not None else None
    prior = {}
    if published is not None:
        for path in sorted(role_files(tree)):
            found, endpoints = _fingerprints(tree[path])
            if found.linkable or endpoints:
                prior[path] = PriorKeys(
                    published_at=published,
                    sketch=found if found.linkable else None,
                    endpoints=endpoints,
                )
    return RoleBase(hashes=hooks_hash(tree), prior=prior)


def file_keys(
    snapshot: VersionSnapshot,
    tree: Mapping[str, bytes],
    base: Mapping[str, str] | RoleBase | None,
) -> list[FileKeys]:
    """The release's new or changed role files as `FileKeys` (`base`: the previous release's
    `role_base`, or its `role_hashes` alone; None for a new package or no base), and its hook
    command lines' endpoints when those changed. A file of too few tokens keeps its
    endpoints, without a sketch. A changed file carries the base's keys of its path, when the
    base has them (`RoleBase.prior`)."""
    published = snapshot.publish.published_at
    if published is None:
        return []
    priors = base.prior if isinstance(base, RoleBase) else {}
    if isinstance(base, RoleBase):
        base = base.hashes
    out = []
    for path, role in sorted(role_files(tree).items()):
        content = tree[path]
        digest = sha256_hex(content)
        if base is not None and base.get(path) == digest:
            continue
        found, endpoints = _fingerprints(content)
        if not found.linkable and not endpoints:
            continue
        out.append(
            FileKeys(
                package=snapshot.ref.name,
                version=snapshot.ref.version,
                published_at=published,
                path=path,
                role=role,
                sketch=found if found.linkable else None,
                endpoints=endpoints,
                prior=priors.get(path),
            )
        )
    commands = "\n".join(c for _, c in sorted(install_commands(tree).items())).encode()
    if commands and (endpoints := endpoint_keys(commands)):
        digest = sha256_hex(commands)
        if base is None or base.get(f"{HOOKS_PATH}#hooks") != digest:
            out.append(
                FileKeys(
                    package=snapshot.ref.name,
                    version=snapshot.ref.version,
                    published_at=published,
                    path=f"{HOOKS_PATH}#hooks",
                    role="install",
                    sketch=None,
                    endpoints=endpoints,
                )
            )
    return out


def hooks_hash(tree: Mapping[str, bytes]) -> dict[str, str]:
    """`role_hashes` plus the hook command lines' hash (`file_keys`'s base)."""
    out = role_hashes(tree)
    commands = "\n".join(c for _, c in sorted(install_commands(tree).items())).encode()
    if commands:
        out[f"{HOOKS_PATH}#hooks"] = sha256_hex(commands)
    return out


class FileKeySink:
    """Stage 3's writer (`ast.LinkSink`): collects the role-file keys of every version it
    reads (thread-safe) for one write after the stage (`taken`); a `CollectingLinkSink`, so
    worker processes each fill their own and the stage's is `extend`ed with theirs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._files: list[FileKeys] = []

    def base(self, snapshot: VersionSnapshot, tree: Mapping[str, bytes]) -> RoleBase:
        return role_base(snapshot, tree)

    def __call__(
        self,
        snapshot: VersionSnapshot,
        tree: Mapping[str, bytes],
        base: RoleBase | None,
    ) -> None:
        found = file_keys(snapshot, tree, base)
        if found:
            with self._lock:
                self._files.extend(found)

    def taken(self) -> list[FileKeys]:
        with self._lock:
            out, self._files = self._files, []
        return sorted(out, key=lambda f: (f.package, f.version, f.path))

    def extend(self, records: Iterable[FileKeys]) -> None:
        """Add what another sink `taken` (a Stage 3 worker process's, decision 0041)."""
        with self._lock:
            self._files.extend(records)
