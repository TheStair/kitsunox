# Kitsunox overview

Kitsunox is a deterministic, multi-stage pipeline that analyzes recent changes to open source
packages and flags likely **software supply chain attacks** for human review. The first target is
the npm ecosystem.

Each stage is cheaper and more over-inclusive than the one after it: metadata triage, static diff
heuristics, AST capability analysis, correlation (including published-tarball vs. git-repo
diffing). Every flagged change gets a report showing which named, weighted rules fired and the
evidence behind them. There is no dynamic analysis: Stage 5, the Docker sandbox, was removed in
step 2 ([decision 0022](decisions/0022-stage5-removed.md)).

> **Status:** Stage 0 (ingest) works for npm. No detection stages yet. See
> [`devlog.md`](devlog.md) for current progress.

## Requirements

- [uv](https://docs.astral.sh/uv/) (it installs the pinned Python 3.14 automatically)

## Install and run

```sh
uv sync                              # create .venv and install locked dependencies
uv run kitsunox --help
uv run kitsunox ingest record        # Stage 0: collect the last 24h of npm releases
uv run kitsunox ingest replay <run>  # re-run a recorded run offline, check output is identical
uv run kitsunox collect              # one unattended tick (hourly by a systemd timer; on the VM an isolated system service, tools/deploy/README.md)
uv run kitsunox run --data-dir data-demo --window-hours 1   # the whole pipeline once, into its own data dir
uv run kitsunox queue                # the review queue across runs, by package (data/queue/index.md)
uv run kitsunox view                 # browse the queue and reports at http://127.0.0.1:8000 (read-only)
uv run kitsunox report daily 2026-12-17   # one UTC day's summary, as `collect` pushes it to the reports repository
```

Runs are written to `data/runs/<run_id>/`. See [stages/ingest.md](stages/ingest.md).

Secrets (e.g. a read-only GitHub token) go in `.env` in the project root. Copy
[`.env.example`](../.env.example) to start. `.env` is gitignored.

With `KITSUNOX_REPORTS_REPO` set to a clone of a private repository, each `collect` tick
writes the daily summaries into it (`daily/YYYY-MM-DD.md`, `latest.md`) and pushes them;
package text in them is defanged so nothing is a link. Reports never go into this code
repository. See [decision 0026](decisions/0026-daily-summaries-in-a-private-reports-repository.md).

## Development checks

```sh
uv run ruff check
uv run ruff format --check
uv run mypy
uv run pytest             # tests marked `network` are skipped; run them with -m network
```

## Safety

Kitsunox never executes fetched package code on the host. Tarballs and source are downloaded and
extracted as data only. Raw downloads, caches and any known-malicious samples live under `data/`,
which is gitignored.

## Further reading

- [`architecture.md`](architecture.md): pipeline, data models, stage contracts
- [`threat-model.md`](threat-model.md): attack patterns and planned coverage
- [`evaluation.md`](evaluation.md): datasets, metrics, results log
- [`validation.md`](validation.md): what's been verified about the implementation, and how
- [`roadmap.md`](roadmap.md): phases and decisions
- [`stages/`](stages/): one page per pipeline stage
- [`decisions/`](decisions/): records of significant design choices
- [`viewer.md`](viewer.md): the local web viewer and its security properties
- [`devlog.md`](devlog.md): project journal
