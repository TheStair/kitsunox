# 0022: Stage 5 removed

**Date:** 2026-12-17
**Status:** Accepted (the owner's decision for step 2: "the sandbox is out; the machine is too
small").
**Supersedes:** [0012](0012-sandbox-design.md) (the sandbox design) and
[0014](0014-stage5-uses-ossf-package-analysis.md) (Stage 5 on OpenSSF package-analysis, with
its 2026-11-01 addendum on the local Docker runner). [stages/sandbox.md](../stages/sandbox.md)
is kept as the record of what was built.
**Stage:** 5 (removed); the report, `collect` and retention lose their Stage 5 parts.

## Context

Stage 5 exported reported versions with install hooks, as offline dependency bundles, for
OpenSSF package-analysis (rel-38), and imported its results as hostile data. From 2026-11-01 a
root-owned runner in `tools/sandbox/` ran those jobs in Docker on the earlier collection VM
(4 vCPUs, 30 GB RAM): a `--privileged` analysis container running podman and gVisor.

- **The machine can't host it.** Collection now runs on a VM with 2 vCPUs and 16 GB RAM,
  where the hourly tick already runs Stages 0-4. A package-analysis job is a privileged
  container around a gVisor sandbox, with up to 20 minutes per job; it would compete with the
  tick for both CPUs and for memory.
- **It never ran here.** Nothing of Stage 5 was installed on this VM: no runner, no timer, no
  `data/sandbox/`, and no run directory holds Stage 5 output (checked 2026-12-17).
- **What it showed when it did run.** On the earlier VM, 2026-11-01/02, it analysed 138
  queued versions (devlog 2026-11-02). It added score to 21 versions, every reviewed one
  benign, and gave none of the 3 malicious versions it ran a finding (offline, their
  exfiltration lookups failed and the record showed a failed install); 37 of 45 failed
  installs failed for want of the network. It helped as review evidence, not as a detector.
- **The code is large.** About 16,800 lines of code and tests (`sandbox/`, `stages/sandbox.py`,
  `rules/sandbox.py`, `tools/sandbox/`) that every change to the report, retention or
  `collect` had to keep working.

## Options

1. **Keep the code, switched off.** Cheap today, but it keeps the 16,800 lines in every gate
   and review, and nothing would exercise it.
2. **Run it on a separate, larger analysis VM** (0014's original airgapped design). Not
   available, and the measured value (above) doesn't justify one now.
3. **Remove it**, keeping the code reachable through the `v0.2.0-capstone` tag.

## Decision

Option 3. Removed:

- `src/kitsunox/stages/sandbox.py`, `src/kitsunox/sandbox/`, `src/kitsunox/rules/sandbox.py`,
  `tools/sandbox/` (setup, runner, uninstall) and their tests;
- the `kitsunox sandbox` command, `collect`'s Stage 5 step and its Stage 5 prune
  (`prune_sandbox`), and the `KITSUNOX_SANDBOX_RESULTS` setting (also in `.env.example`);
- `SANDBOX_SNAPSHOT` from `core/run.py` (`STAGE_SNAPSHOTS` is Stage 2's and Stage 4's);
- the report's Stage 5 inputs (`sandbox.jsonl`, `sandbox.json`), its `sandbox` block, the
  "Stage 5: sandbox" finding group and the index's Stage 5 line;
- the stray `src/kitsunox/stages/gitdeps.py.orig`.

Kept: `ecosystems/npm/ranges.py` (written for the dependency bundles; Stage 4's git
dependencies resolve `semver:` ranges with it) and `npm.install-script-obfuscated` (HIGH),
which now only puts unreadable install code at the front of the queue. Its finding text ("Only
a sandbox run can show what it does") is unchanged, so its output and version stay the same.

## Consequences

- The pipeline ends at Stage 4 and the report. Runtime behaviour (threat-model row 11) is not
  covered: install code is read statically, and obfuscated install code is reported, not run.
- A `report.json` written while Stage 5 existed has a `sandbox` key (`{}` unless Stage 5 ran);
  `Report` drops it on load, so the queue, the viewer and a rescore still read old reports.
- A leftover `sandbox-snapshot.json`, `sandbox.jsonl` or `data/sandbox/` is ignored: its blobs
  are no longer kept by retention, and nothing deletes the directory. None exists on the
  current VM's data.
- Verdict ranks no longer move because Stage 5 results arrived; only a rescore rebuilds a
  report.
- If dynamic analysis comes back, it starts from 0012's threat analysis and 0014's import
  rules on the tag, on a machine sized for it, and gets a new decision.
