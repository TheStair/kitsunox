"""Where an npm release's code should come from: its GitHub repository, the package's
directory in it (`repository.directory`, for monorepos), and the commit.

The commit is `gitHead` when the release records one (`npm publish` from a git working tree
adds it). Otherwise it is the commit of a release tag, in the shapes release tools use:
`v1.2.3`, `1.2.3`, `name@1.2.3` (changesets, lerna), `name-v1.2.3` (release-please). A tag
is weaker evidence than `gitHead`: anyone with push access can move it, so the comparison
records which was used.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Final

from kitsunox.core.models import Change, VersionSnapshot
from kitsunox.ecosystems.npm.install import files_named
from kitsunox.ecosystems.npm.rules.metadata import (
    INSTALL_HOOKS,
    runtime_dependencies,
    scripts,
    snippet,
)
from kitsunox.githost.github import GitHubRepo
from kitsunox.stages.repo import ManifestDifference
from kitsunox.util import jsonsafe

# Every dependency section a repository's manifest may list a package under: build tools move
# entries between them (and rewrite `workspace:` specs), so only the name is compared.
_DEPENDENCY_SECTIONS: Final = (
    "dependencies",
    "optionalDependencies",
    "peerDependencies",
    "devDependencies",
    "bundleDependencies",
    "bundledDependencies",
)

_SHA: Final = re.compile(r"^[0-9a-f]{40}$")


class NpmLocator:
    def repository(self, change: Change) -> tuple[GitHubRepo, str] | None:
        repo = GitHubRepo.from_url(change.repository_url)
        if repo is None:
            return None
        return repo, _directory(change.new.manifest.get("repository"))

    def commit(self, change: Change, refs: Mapping[str, str]) -> tuple[str, str] | None:
        return _commit(change.new, refs)

    def previous_commit(self, change: Change, refs: Mapping[str, str]) -> tuple[str, str] | None:
        return _commit(change.previous, refs) if change.previous is not None else None

    def package_directory(self, change: Change, repo: Mapping[str, bytes]) -> str | None:
        """The directory of the repository's `package.json` named like the release: the root's
        if it matches, else the shallowest. Monorepos often don't set `repository.directory`,
        and their root manifest (a private workspace) says nothing about one package's scripts
        or dependencies: comparing with it reported Playwright's install hooks as missing from
        git. With no name match, the root still counts unless it is a workspace: forks and
        renamed packages (`wdio-web-reporter` from `wdio-spec-reporter`) keep their repository's
        manifest under the old name."""
        manifests = sorted(
            (
                path.removesuffix("package.json").rstrip("/")
                for path in repo
                if path.rpartition("/")[2] == "package.json" and "node_modules/" not in path
            ),
            key=lambda directory: (directory.count("/") + bool(directory), directory),
        )
        for directory in manifests:
            manifest = _manifest(repo, f"{directory}/package.json" if directory else "")
            if manifest is not None and manifest.get("name") == change.new.ref.name:
                return directory
        root = _manifest(repo)
        if root is None or "workspaces" in root or root.get("private") is True:
            return None
        return ""

    def manifest_differences(
        self,
        package: Mapping[str, bytes],
        repo: Mapping[str, bytes],
        whole: Mapping[str, bytes] | None = None,
    ) -> tuple[ManifestDifference, ...]:
        """Install hooks the release runs that the repository's `package.json` doesn't have
        (or has differently), and runtime dependencies the repository's manifest doesn't name
        anywhere. Nothing if either manifest is missing or unreadable. A hook difference says
        which repository file writes the hook, if one does (`built_by`)."""
        ours, theirs = _manifest(package), _manifest(repo)
        if ours is None or theirs is None:
            return ()
        differences = []
        repo_scripts = scripts(theirs)
        version = ours.get("version")
        for hook, command in sorted(scripts(ours).items()):
            if hook in INSTALL_HOOKS and _normalised(command) != _normalised(
                repo_scripts.get(hook, "")
            ):
                differences.append(
                    ManifestDifference(
                        field=f"scripts.{hook}",
                        package=snippet(command),
                        repo=snippet(repo_scripts.get(hook)),
                        built_by=built_by(
                            command,
                            version if isinstance(version, str) else "",
                            package,
                            whole if whole is not None else repo,
                        ),
                    )
                )
        named: set[str] = set()
        for section in _DEPENDENCY_SECTIONS:
            listed = theirs.get(section)
            if isinstance(listed, Mapping | list):  # bundleDependencies may be a list
                named.update(name for name in listed if isinstance(name, str))
        for name, spec in sorted(runtime_dependencies(ours).items()):
            if name not in named:
                differences.append(
                    ManifestDifference(
                        field=f"dependencies.{name}", package=snippet(spec), repo=None
                    )
                )
        return tuple(differences)


MAX_SEARCHED_BYTES: Final = 1024 * 1024  # repository files searched for a hook's command


def built_by(
    command: str, version: str, package: Mapping[str, bytes], repo: Mapping[str, bytes]
) -> str | None:
    """The repository file that writes this install hook into the release's manifest, if
    there is one: the hook runs at least one package file, every such file is in the
    repository byte for byte (any path; line endings normalised), and a repository file
    other than those holds the command, with the release's version as a placeholder there
    (`${VERSION}`). Then the hook went through git, though not as the manifest's text.
    `nutui-react`'s `scripts/build-taro.mjs` adds `node postinstall.js` and copies
    `scripts/postinstall.js`. An inline command (`node -e ...`) names no file and never
    qualifies."""
    named = sorted(files_named(command, package))
    if not named:
        return None
    shipped = {_content(package[path]) for path in named}
    found: set[bytes] = set()
    for data in repo.values():  # no copy of the whole repository: monorepos are large
        if (content := _content(data)) in shipped:
            found.add(content)
            if len(found) == len(shipped):
                break
    if found != shipped:
        return None
    parts = [p.strip() for p in (command.split(version) if version else [command])]
    parts = [p for p in parts if p] or [command.strip()]
    for path in sorted(repo):
        data = repo[path]
        if len(data) > MAX_SEARCHED_BYTES or path.endswith("package.json"):
            continue
        if _content(data) in shipped:
            continue
        text = data.decode("utf-8", "replace")
        if all(part in text for part in parts):
            return path
    return None


def _content(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n")


def _manifest(tree: Mapping[str, bytes], path: str = "") -> dict[str, object] | None:
    raw = tree.get(path or "package.json")
    if raw is None:
        return None
    try:
        manifest = jsonsafe.loads(raw)
    except ValueError:
        return None
    return manifest if isinstance(manifest, dict) else None


def _normalised(command: str) -> str:
    return " ".join(command.replace("node_modules/.bin/", "").split())


def _commit(version: VersionSnapshot, refs: Mapping[str, str]) -> tuple[str, str] | None:
    """A release's commit: its `gitHead`, else the commit of a release tag."""
    head = version.publish.git_head
    if head is not None and _SHA.match(head):
        return head, "gitHead"
    for tag in release_tags(version.ref.name, version.ref.version):
        commit = refs.get(f"refs/tags/{tag}")
        if commit is not None:
            return commit, f"tag {tag}"
    return None


def release_tags(name: str, version: str) -> tuple[str, ...]:
    short = name.rsplit("/", 1)[-1]
    return tuple(
        dict.fromkeys(
            (
                f"v{version}",
                version,
                f"{name}@{version}",
                f"{short}@{version}",
                f"{name}@v{version}",
                f"{short}-v{version}",
                f"{short}@v{version}",
            )
        )
    )


def _directory(repository: object) -> str:
    """`repository.directory`, if it is a plain relative path; otherwise the repository root."""
    if not isinstance(repository, Mapping):
        return ""
    directory = repository.get("directory")
    if not isinstance(directory, str):
        return ""
    parts = [p for p in directory.strip().strip("/").split("/") if p not in ("", ".")]
    if any(p == ".." or "\\" in p for p in parts):
        return ""
    return "/".join(parts)
