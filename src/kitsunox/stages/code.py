"""Stage 3 wiring for npm: the rule set, the install-entry and load-entry finders and the files
run as code under other names (`code_files`, step 4 W8) that `kitsunox ast` and `collect`
use. Kept apart from `stages/ast.py`, which is ecosystem-agnostic."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from typing import Final

import httpx

from kitsunox.core.models import PackageBatch
from kitsunox.core.run import DataDir
from kitsunox.ecosystems.npm.code_files import code_files
from kitsunox.ecosystems.npm.entry import load_sources
from kitsunox.ecosystems.npm.install import gyp_commands, install_sources
from kitsunox.ecosystems.npm.links import FileKeySink
from kitsunox.ecosystems.npm.registry import NpmEcosystem
from kitsunox.ecosystems.npm.rules.disguised_process import RULES as NPM_DISGUISED_RULES
from kitsunox.ecosystems.npm.rules.download_exec import RULES as NPM_DOWNLOAD_EXEC_RULES
from kitsunox.ecosystems.npm.rules.install_code import RULES as NPM_CODE_RULES
from kitsunox.ecosystems.npm.rules.install_download import RULES as NPM_DOWNLOAD_RULES
from kitsunox.ecosystems.npm.rules.install_inert import RULES as NPM_INERT_RULES
from kitsunox.ecosystems.npm.rules.install_loader import RULES as NPM_LOADER_RULES
from kitsunox.ecosystems.npm.rules.install_persistence import RULES as NPM_PERSISTENCE_RULES
from kitsunox.ecosystems.npm.rules.install_shapes import RULES as NPM_SHAPE_RULES
from kitsunox.ecosystems.npm.rules.load_time import RULES as NPM_LOAD_RULES
from kitsunox.ecosystems.npm.rules.shipped_exe import RULES as NPM_SHIPPED_EXE_RULES
from kitsunox.ecosystems.npm.rules.undeclared import RULES as NPM_UNDECLARED_RULES
from kitsunox.rules.agent_write import RULES as AGENT_WRITE_RULES
from kitsunox.rules.agents import RULES as AGENT_RULES
from kitsunox.rules.beacon import RULES as BEACON_RULES
from kitsunox.rules.capabilities import RULES as GENERIC_CODE_RULES
from kitsunox.rules.decoded import RULES as DECODED_RULES
from kitsunox.rules.engagement import RULES as ENGAGEMENT_RULES
from kitsunox.rules.folded import RULES as FOLDED_RULES
from kitsunox.rules.load_exfil import RULES as LOAD_EXFIL_RULES
from kitsunox.rules.remote_eval import RULES as REMOTE_EVAL_RULES
from kitsunox.rules.unanalysed import RULES as UNANALYSED_RULES
from kitsunox.stages.ast import CodeRule, record_ast
from kitsunox.stages.funnel import FunnelMode
from kitsunox.stages.links import LinkStore
from kitsunox.util.files import atomic_write

# Stage 3's link-store counts, next to `ast.jsonl`.
AST_LINKS: Final = "ast-links.json"
CODE_RULES: Final[tuple[CodeRule, ...]] = (
    *GENERIC_CODE_RULES,
    *FOLDED_RULES,
    *DECODED_RULES,
    *REMOTE_EVAL_RULES,
    *LOAD_EXFIL_RULES,
    *ENGAGEMENT_RULES,
    *BEACON_RULES,
    *AGENT_WRITE_RULES,
    *AGENT_RULES,
    *NPM_CODE_RULES,
    *NPM_SHAPE_RULES,
    *NPM_PERSISTENCE_RULES,
    *NPM_DOWNLOAD_RULES,
    *NPM_LOADER_RULES,
    *NPM_INERT_RULES,
    *NPM_UNDECLARED_RULES,
    *NPM_LOAD_RULES,
    *NPM_DOWNLOAD_EXEC_RULES,
    *NPM_SHIPPED_EXE_RULES,
    *NPM_DISGUISED_RULES,
    *UNANALYSED_RULES,
)


def run_code_stage(
    data: DataDir,
    run_id: str,
    *,
    workers: int = 8,
    client: httpx.Client | None = None,
    funnel: FunnelMode = "shadow",
    processes: int = 1,
    progress: Callable[[], None] | None = None,
) -> tuple[PackageBatch, ...]:
    """Stage 3 on the run, then the role-file keys it collected into the link store (step 4
    W23, `stages/links.py`), counted in `ast-links.json` (`files`, or the store's `error`: a
    store that can't be written loses this run's keys, never the stage). `processes`: worker
    processes for the batches (`record_ast`, decision 0041; 1: threads, as before).
    `progress` is called as each batch is done."""
    sink = FileKeySink()
    batches = record_ast(
        data,
        run_id,
        NpmEcosystem,
        CODE_RULES,
        install_entries=install_sources,
        build_commands=gyp_commands,
        load_entries=load_sources,
        code_files=code_files,
        workers=workers,
        client=client,
        mode=funnel,
        links=sink,
        processes=processes,
        progress=progress,
    )
    info: dict[str, object] = {"files": 0, "error": None}
    try:
        with LinkStore(data.links_db) as store:
            info["files"] = store.add_files(sink.taken())
    except sqlite3.Error as exc:
        info["error"] = f"{type(exc).__name__}: {exc}"[:300]
    atomic_write(data.run_dir(run_id) / AST_LINKS, json.dumps(info, indent=2).encode())
    return batches
