# 0041: Stage 3 in worker processes

**Date:** 2026-12-27
**Status:** Accepted as an option, off by default (`collect --stage3-processes 1`). Turning it
on is the owner's call: `sudo tools/deploy/install.sh ... --stage3-processes 2`.
**Code:** `stages/ast.py` (`ast_run_in_processes`, `in_order`, `worker_pool`, `DataDirWorker`,
`BatchWorker`, `CollectingLinkSink`, `WorkerDiedError`; `record_ast(processes=...)`),
`stages/code.py` (`run_code_stage(processes=...)`), `ecosystems/npm/links.py`
(`FileKeySink.extend`), `collect.py` (`collect`/`run_stages(stage3_processes=...)`), `cli.py`
(`collect --stage3-processes`, `schedule system --stage3-processes`), `deploy.py`
(`SystemService.stage3_processes`), `tools/deploy/install.sh` (`--stage3-processes`); tests in
`tests/stages/test_ast_processes.py` (with `tests/stage3_workers.py`), `tests/test_deploy.py`,
`tests/test_cli.py`, `tests/test_collect.py`.

## Context

Since step 4 went live (`c2f1e19`, 2026-12-26 00:24Z) every tick has run back to back, 3 to
3.8 hours for 15-16k changes (about 3.5 feed-hours), and the collector is about 3.5 hours
behind the feed. The journal's `Consumed ... CPU time` equals the tick's wall time (3h 37min
of CPU over 3h 37min, 3h 39min over 3h 48min): the tick uses one of the VM's two cores.

Where the time goes, from the stage seconds each run records in `correlate.json`
(`funnel.timings`) for the four ticks of 2026-12-26 11:22Z to 2026-12-27 01:40Z:

| run | triage | static | capture | **ast** | correlate | ast share |
|---|---|---|---|---|---|---|
| `20261226T112248Z` | 37 s | 3,634 s | 108 s | **9,132 s** | 315 s | 69% |
| `20261226T151059Z` | 26 s | 2,227 s | 95 s | **9,916 s** | 561 s | 77% |
| `20261226T185850Z` | 28 s | 2,158 s | 96 s | **10,002 s** | 347 s | 79% |
| `20261226T223529Z` | 26 s | 1,973 s | 99 s | **8,382 s** | 305 s | 78% |

Stage 3 is 69-79% of a tick (2.3-2.8 hours); Stage 2 is most of the rest. And what Stage 3
does is CPU work in Python: a single-process profile of every 10th batch of the smallest
replayed run (`ws-final/runs/20261217T053617Z-npm`, 57 of 563 batches, 67 versions, `nice 19`,
cProfile on, the network refused) spent **178.4 of 186.4 CPU seconds (96%) in
`lang.javascript.analyse_source`** with a cold capability cache: the tree-sitter query walks
(`QueryCursor.matches`, 43.6 s) and parses (18.2 s), then the extractor's Python passes
(`_walk_messages` 20.3 s, `program_uses` 23.8 s, `taint`/`flow` 33 s, `words._index` 13.1 s,
`agent_spans` 4.4 s). The same batches with every file cached took **7.5 CPU seconds**:
reading the tarballs, the profiles, the 26 rules and the gate together are 4% of a cold
batch. (Its wall time is not a measure: the bench's refusing client made `HttpFetcher` back off
on the tarballs the replay never recorded.) The tick's eight Stage 3 threads share one
interpreter lock, so they run that work one at a time.

Batches are independent units: each loads its own base and previous releases, the link sink's
per-version base is kept per batch, and the capability cache is pure (a content hash's result
is the same whoever computes it) and already shared by processes (SQLite in WAL mode, decision
0025). So the stage can be split across processes without changing what it computes.

## Options

1. **More threads, or a lock-free extractor.** No: the work is Python bytecode and tree-sitter
   calls under the GIL; more threads only add memory (eight threads already hold eight
   batches' trees).
2. **A free-threaded Python build (3.14t).** Every dependency (pydantic-core, tree-sitter and
   its grammars) would need free-threaded wheels, and the whole pipeline's thread safety would
   be re-examined. Too wide for a throughput fix.
3. **Make the extractor faster.** Worth doing (devlog 2026-12-25 lists the hot passes), but it
   changes `lang/` and needs a golden comparison per change; it does not use the second core.
4. **A process pool for Stage 3's batches (chosen).** The narrowest change that uses both
   cores: the same `analyse_batch` per batch, in worker processes, with the results passed back
   as the same records, in the same order. Stage 4 already does this for archive extraction
   (`repo.compare_pool`).
5. **A process pool for Stage 2's file rules as well.** Stage 2 is 17-30% of a tick; its time
   is split between fetching tarballs (network) and the rules. Not measured here, and the
   change would be wider (its snapshot is recorded as it fetches). Left for later.

## Decision

`record_ast(processes=N)`, `run_code_stage(processes=N)` and `collect --stage3-processes N`
(1 to 8; default **1**, which is the code path of before, threads and all). With N above 1:

- **Workers.** `worker_pool`: a `ProcessPoolExecutor` of N processes, `forkserver` (the tick
  has threads running; as Stage 4), each replaced after `BATCHES_PER_WORKER` (200) batches so
  the memory one large batch left fragmented is given back (as Stage 4's
  `COMPARISONS_PER_WORKER`). Each worker is made once by a picklable `WorkerSetup`;
  `record_ast`'s is `DataDirWorker`: its own `HttpFetcher` on the data directory's blob store
  and immutable index (a fresh snapshot, as `record_ast`'s; Stage 2's snapshot is what is
  kept), its own default HTTP client, the data directory's `ast.sqlite`, the rules
  (`CODE_RULES` pickle by value; their classes by name), the ecosystem's wiring functions (by
  name), the audit salt and the funnel mode read once in the parent, and a link sink of the
  parent's type.
- **One batch per worker at a time; bounded hand-out.** A worker receives one `static.jsonl`
  line, analyses it single-threaded, and returns the analysed `PackageBatch` and the link
  records it made (`CollectingLinkSink.taken`). `in_order` hands out at most
  `processes * AHEAD_PER_WORKER` (128 with N = 2) lines before the next one in order comes
  back, so results that finish early wait for at most that many (`pool.map` hands everything
  out at once). The window is wide because a full window behind one slow batch (a minute for a
  large bundle) idles the other worker; a waiting result is an analysed `PackageBatch`, which
  the parent keeps anyway, and a worker holds one batch's files whatever the window. The
  parent holds what `ast_run` always held: the lines and the results.
- **Same output.** Results are taken in input order, so `ast.jsonl` has the same batches in the
  same order, written by the same `write_jsonl` in the parent; the parent's `FileKeySink` is
  `extend`ed with each worker's records and sorts them in `taken`, so `ast-links.json` and the
  link store get the same rows.
- **Same errors.** What `analyse_batch` lets through (`core.guard.PASS_THROUGH`:
  `DiskSpaceError`, `FetchError`) is raised in the parent with its type (the pool pickles it),
  the batches not yet started are cancelled, and nothing is written: `collect` gives a catch-up
  up on a full disk and retries the network on a later tick, as before. The per-package guards
  (`code.unanalysed`) run inside the worker, unchanged. A worker that dies (a signal, the OOM
  killer, a setup that fails) is `WorkerDiedError`: the stage fails as a whole and writes
  nothing, as when the tick's own process is killed, and the run resumes from Stage 3 on the
  next tick. Under the system service an out-of-memory kill stops the whole unit anyway
  (`OOMPolicy=stop`), exactly as today. (Since [0047](0047-stage4-memory-and-stall-guard.md)
  the unit has `OOMPolicy=continue`: the stage fails, is alerted, and the tick goes on.)
- **Only with the default client.** A client can't be handed to another process. `record_ast`
  keeps a given one (a test's mock, `rescore --offline`'s refusing client) in its threads,
  whatever N says; the live tick passes none. A link sink that can't collect (no `taken`/
  `extend`) is refused with N above 1 (`TypeError`), never silently dropped.
- **The unit.** `schedule system --stage3-processes N` writes `--stage3-processes N` into
  `ExecStart` only when N is not 1, so the unit written without it is byte for byte the one
  written before the option, and still runs if the code is rolled back. `install.sh
  --stage3-processes N` (1-8) passes it on.

## Evidence

- **Equivalence on a copied run.** `ws-final/runs/20261217T053617Z-npm` (563 batches, the
  smallest Stage 2 output in the replay copy), offline (refused network, the workspace's blobs),
  a fresh cold `ast.sqlite` each, `nice 19` in a 1.5 GB memory scope, one run at a time:
  N = 1 (`ast_run`, two threads; an eight-thread run was stopped at 1.47 GB, near the session's
  1.5 GB budget) and N = 2 (`ast_run_in_processes` with `DataDirWorker`, `AHEAD_PER_WORKER` 2
  at the time; the window doesn't change what is written).

  | | N = 1 | N = 2 |
  |---|---|---|
  | `ast.jsonl` SHA-256 | `9c7c07ae...403c7` | `9c7c07ae...403c7` (**byte-identical**, `cmp`) |
  | link records (167) | `970febf9...4bc` | `970febf9...4bc` (identical) |
  | batches / versions / flagged | 563 / 677 / 0 | 563 / 677 / 0 |
  | CPU seconds | 796.3 (the process, all threads) | 702.8 (4 workers 702.5, two replaced after 200 batches; parent 0.3) |
  | peak RSS | 1,449 MB (one process) | workers 502-867 MB each, parent 95 MB |
  | wall (beside a tick using the other core) | 874 s | 750 s |

  A second N = 1 run (two threads, its link dump failed) wrote the same `ast.jsonl`. What Stage 4
  takes from Stage 3 is `ast.jsonl` and the link store's rows (the 167 records), both the same,
  and it is deterministic over its recorded inputs, so its `correlate.jsonl` is the same; it was
  not re-run. The workspace's own
  `ast.jsonl` (`final-36ce583`) differs, as it should: it was written by older rules. Wall times
  are not a speed measure here: the collector's tick used one core throughout, so both runs
  shared the other.
- **Tests** (`tests/stages/test_ast_processes.py`): processes write byte for byte what threads
  write, with batches finishing out of order and a link sink; one process and no sink;
  `DiskSpaceError`, `TransientFetchError` and `ValueError` raised as from the threads, nothing
  written; a worker killed with SIGKILL is `WorkerDiedError`, nothing written; workers replaced
  after `BATCHES_PER_WORKER` batches (four processes for seven batches at 2 per worker) with the
  output unchanged; `in_order` never has more than `ahead` out, keeps the order, raises the
  first error in order and cancels the rest; `record_ast` hands a picklable `DataDirWorker`
  with the parent's sink type, salt and mode, the worker it makes analyses a batch; a given
  client stays in threads; a sink that can't collect is refused. `test_deploy.py`: the option
  is written only when not 1 and refused outside 1-8; `install.sh` passes it.

## Consequences

- **Speed-up (estimate, from CPU time).** Splitting cost no CPU in the comparison (702.8 s in
  processes against 796.3 s in threads; the difference is within what the collector's load
  does to CPU time, so read it as "no overhead", not as a saving). Stage 3 is 96% parsing that
  splits by batch, so on the two cores its wall time halves: the live ticks' 8,382-10,002 s of
  Stage 3 becomes about 4,200-5,000 s, 1.2-1.4 hours less per tick. A 3.5-feed-hour tick goes
  from 3.1-3.8 hours to about 1.9-2.4 (0.55-0.7 hours per feed-hour), so each tick leaves a lag
  of 0.55-0.7 of the one it started with, and the 3.5-hour lag is down to an hour after three or
  four ticks (about 4-6 hours). This assumes the second core is free during Stage 3 (side jobs on the VM take from it)
  and that no single batch dominates a run (the last large batch runs alone). Unproven until a
  live tick runs with it.
- **Memory.** A worker holds one batch's files; today eight threads hold up to eight batches in
  one process (the live tick's Stage 3 at 02:35Z on 2026-12-27: 6.0 GB anonymous memory, 4.0 GB
  page cache, in the unit's cgroup). With two workers, Stage 3 holds two batches at a time, each
  worker is replaced after 200 batches, and the parent keeps what it kept (the lines and the
  results) plus whatever Stages 1-2 left it. In the comparison the workers peaked at 0.5-0.9
  GB and the parent at 95 MB, against 1.45 GB for two threads in one process. The journal's
  "11.0G memory peak" of every recent tick is `MemoryHigh=11G` itself, page cache included:
  the cgroup reclaims cache there, it is not the tick's live memory. Workers are in the same
  unit, under the same `MemoryMax=13G`.
- **Nothing changes until the owner turns it on.** The default is today's code path; deploying
  this commit with `update.sh` leaves the unit as it is.
- **What it does not fix.** Stage 2 (17-30% of a tick) still runs on one core, and the
  extractor's cost per file is unchanged (option 3). The comparison budget and the young route
  are discussed in the devlog entry of 2026-12-27.

## Addendum: answers through files (2026-12-27)

A review found one death the pool did not survive. A worker killed (OOM, a signal) while it
wrote its pickled `PackageBatch` into the pool's shared result pipe left half a message there.
CPython's pool manager (3.14.11, `concurrent/futures/process.py`
`wait_result_broken_or_wakeup`) waits on the pipe and the workers' sentinels, then reads a
whole message without watching the sentinels; the parent and the surviving workers keep the
pipe's write end open, so the read never ends, and the dead worker held the queue's write lock,
so the survivors block on their next answer. The parent's `future.result()` waited forever, and
the unit (`Type=oneshot`, no `RuntimeMaxSec`) with it, so no later tick would start. Rare (the
send takes milliseconds; an OOM kill of the unit stops it whole, `OOMPolicy=stop`), but a hang,
not a failed tick.

- **Change.** `_analyse_in_worker` pickles its answer to a file of its own in a
  `.ast-answers-*` directory of the run's directory and returns the file's name; the parent
  reads the answers in order (`_answer`) and removes each. An error is pickled there too, with
  its traceback as a note, and raised in the parent with its type. A file's name is a message
  of at most `PIPE_BUF` bytes, which a pipe takes in one write or not at all, so a worker
  killed while answering leaves no half message, and the pool's sentinel watch sees it die:
  `BrokenProcessPool`, `WorkerDiedError`, nothing written.
- **Rejected:** a deadline on each result (`future.result(timeout=...)`): the pool's manager
  thread stays blocked in its read, so `shutdown` and the interpreter's exit (which joins it)
  hang anyway; a `RuntimeMaxSec` on the unit: it bounds the hang but a tick runs 3-4 hours, so
  the bound would be most of a day of lag, and it is deployment configuration, the owner's.
- **Tests.** `test_a_worker_killed_while_answering_fails_the_stage` (a worker whose process
  cuts its first message after analysing one batch as a kill would: whole when it fits in
  `PIPE_BUF`, halfway otherwise) hung at `2fd647f` and now ends in `WorkerDiedError` with no
  answer left behind; a killed tick's directory is removed by the next run
  (`test_no_link_sink_and_one_process`).
- **Cost.** One more write and read of each answer, on the data disk, against the analysis'
  minutes; the answers waiting behind a slow batch now wait on disk rather than in the parent.
- **Not changed.** Stage 4's `repo.compare_pool` has the same exposure; its answers are
  comparison results, and the same change would fit it.
