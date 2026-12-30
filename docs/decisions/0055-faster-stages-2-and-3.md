# 0055: Stages 2 and 3 do the same work in less time

**Date:** 2026-12-30
**Status:** Accepted, amended the same day after a review ([below](#review)). Not deployed. No rule version, extractor
version or cache scope changes, and no finding does for a file the old code could read.
**Code:** Stage 3: `lang/scopes.py`, `lang/nodes.py`, `lang/cursor.py` (`share_tree`, `Cursor`),
`lang/memo.py`, `lang/javascript.py` (`mask_comments_and_messages`, `load_specifiers`), `lang/flow.py`,
`lang/taint.py`, `lang/programs.py` (`_Scopes.seen`), `lang/agent_paths.py`, `lang/at_load.py`,
`util/content_memo.py`, `util/sketch.py`, `ecosystems/npm/links.py`, `stages/links.py` (`endpoint_keys`).
Stage 2: `rules/words.py`, `rules/static.py`, `rules/signatures.py`, `rules/browser_credentials.py`,
`rules/padding.py`, `rules/invisible.py`, `util/encoded.py`, `stages/rule_workers.py`. Tests:
`tests/lang/test_one_walk.py`, `tests/rules/test_words.py`, `tests/stages/test_rule_workers.py`,
`tests/util/test_content_memo.py`.

## Context

About 4,800 to 5,000 releases arrive an hour and a tick finishes about 4,500 to 5,000, so reports come
about three days late ([0054](0054-runs-bounded-by-size.md)). In the run of 78,242 changes, Stage 2 took
about 4.6 hours, mostly on one core, and Stage 3 about 7.5 hours on two processes.

A profile of 260 random batches of that run said where the CPU time goes:

- **Stage 3 is large bundles.** 1% of the files take 77% of the analysis. Most of it was Python visiting
  every node of a tree, regular expressions tried at every character, and Python's garbage collector
  walking the lists of nodes those visits made (16% on the largest files).
- **Stage 2 is its file rules** on files no cache has: 85%. They hold the interpreter's lock, so eight
  threads ran them one at a time.

Recall comes first, so only changes with byte-identical output were considered.

## Decision

1. **Stage 3 asks tree-sitter instead of visiting nodes.** One query walk gives a file's functions and
   declarations (`lang/scopes.py`), another the comments and messages to blank.
2. **A file has one tree.** Agent writes and their mask parsed it again for each target.
3. **Its tree is freed when the file is done.** Two of the readers' objects held each other, which kept
   the tree in memory until the collector ran.
4. **Expressions are tried only where they can match.** Each has a list of words, or a simpler expression,
   that every match needs. The full expression still decides.
5. **What was asked of the same bytes is remembered** within a process: what a file loads, and its link
   fingerprints. In memory only, so there is no version to bump.
6. **No walk may hold more open matches than tree-sitter can number** (`lang.cursor.Cursor`). It crashed
   Stage 3 before this work too ([Review](#review)).
7. **Stage 2's file rules run in worker processes** when `--stage3-processes` is above 1. A thread hands a
   file of 4 KB or more to an idle worker and waits. Downloads, the request snapshot, retries, the cache
   and gate 2 stay in the stage's process. If a worker dies, the stage reads that file itself.

### Why the existing option

The live unit already has `--stage3-processes 2`. A new option would need `install.sh`, and older code
would refuse the unit after a rollback. The cost is a name that now says too little.

### Rejected

- **Whole batches in Stage 2's workers, as Stage 3 does.** Each worker would record its own request
  snapshot, to be merged, and retries and the stall guard would have to span processes. The rules alone
  are 90% of the CPU time, so little is lost.
- **Turning the garbage collector off, or raising its threshold.** After points 1 and 3 it is 3% of the
  analysis, and it is the safety net for memory.
- **Python's JIT.** No difference on the 24 costliest files.
- **`\b` moved behind the first letter in every expression.** For words that start with many different
  letters it was slower, so those are unchanged.
- **Keeping loads and fingerprints on disk.** It would save a little more on files an earlier run read, for
  one more cache with a version of its own.
- **One joint query walk for files over 4 MB too** (in the first version, taken back). It saves a quarter to a
  half of such a file's time, by a rough count a tenth of Stage 3. But files dense in calls needed 41 to 84% more
  memory, and 2 MB of nothing but calls already takes 1 GB, so one crafted file of 16 MB could reach the unit's
  limit alone. It is the owner's to choose (`cursor.MAX_JOINT_BYTES`).
- **Skipping work:** enforce mode for speed, or reusing a near-identical bundle's result. Both can lose a
  finding, and the profile put enforce mode's saving at 2%.

## Evidence

**Same output.** Stages 2 and 3 of the old code (`a0df018`) and the new, over random batches of two live runs,
tarballs from the blob store, npm refused, empty caches, one thread. The SHA-256 of every batch's record was
compared, and the link records.

| Sample | Versions (without files) | Records compared | Different | Stage 2, CPU s | Stage 3, CPU s |
|---|---|---|---|---|---|
| `20261229T153945Z`, 259 batches | 694 (50) | 520 | 0 | 159.1 to 72.2 | 255.4 to 175.7 |
| The same run, other batches, 138 | 312 (24) | 280 | 0 | 77.8 to 37.4 | 114.9 to 84.3 |
| An earlier run, 90 batches | 329 (291) | 180 | 0 | 15.7 to 6.5 | 22.2 to 17.2 |

- That is 970 versions read (9 are in both samples of the first run) and 671 findings, with Stage 2 at 2.2 times and Stage 3 at 1.4 times the speed in the
  first two. The CPU seconds were taken beside the collector, so only the ratios mean something.
- The combined SHA-256 of the first sample's records, old and new: `de6e1d75...` (static), `347c4723...` (ast).
- Batches with a file over 5 MB are left out of Stage 3 in this table, since the old code needs more memory
  for them than the measurements were allowed.
- 1,542 files analysed one by one gave the same result, including the 120 costliest.

**The largest files need less memory.** One process, old to new:

| File | CPU s | Peak memory, MB |
|---|---|---|
| `monaco.js`, 4.4 MB | 15.4 to 11.4 | 851 to 398 |
| A bundle, 4.5 MB | 6.9 to 5.2 | 453 to 243 |
| An Angular library, 4.6 MB | 3.2 to 3.2 | 166 to 166 |
| `dist/cli.js`, 6.7 MB | over the 1,200 MB limit, to 22.1 | over 1,200 to 672 |

The new numbers are of the amended code. The first version took 8.3, 2.7, 1.9 and 16.8 s.

**Stage 2's workers.** Over 70 batches, 48.9 CPU s in place became 4.6 in the stage's process and 47.0 in two
workers, with the same records: 5% more CPU, and 91% of it can run on the other core.

**Comparisons kept as tests.** `test_one_walk.py` and `test_words.py` hold the old code or expression beside
the new one and compare them over random pieces of code, also cut so that it doesn't parse. They passed with
20,000 cases each.

## Consequences

- **The estimate is 1.4 to 1.8 times the speed for Stages 2 and 3 together:** from 12.1 hours to between 6.8
  and 8.5 for a run like that one. This is a projection, not a measured run. It assumes:
  - Stage 3 gains between 1.16 and 1.4: the first two samples gave 1.4, the review's two 1.30 and 1.16, and the
    three files of 4.4 to 4.6 MB 1.3 together;
  - two busy processes do 1.5 times the work of one, since the VM's two CPUs share one physical core;
  - Stage 2's downloads don't become the limit. If they do, it stays nearer 2 hours than 1.4.
- **In releases an hour:** about 6,100 to 7,000, if the rest of a tick stays at the 4.4 hours that 4,750 an
  hour implies. That is above what arrives, so the queue would shrink on weekdays too.
- **The first runs of this branch are slower than later ones.** Its extractor and rules are newer than the
  live ones, so both caches start empty. That is true without this change as well.
- **Memory falls** for the large files measured, or stays the same. Stage 2 has two more
  processes, 124 MB each in the test.
- **A rule's words must be kept with its pattern.** A word missing from a list would lose findings silently.
  `test_words.py` writes random texts from each pattern and fails if one has none of the words.
- **Not measured:** a whole run, two processes side by side, packages read partially (about half of the
  modelled cost), and malware samples. The held-out half was not touched.

## Review

A review of the first version (commit `34fc5ce`, 2026-12-30) crashed Stage 3 with a crafted file.

**The crash.** tree-sitter 0.25 numbers a query's open matches (begun, not yet complete) in 16 bits. With more than
65,535, the process ends with a segmentation fault. No `except` catches that, and a dead worker ends Stage 3 for
the whole run, which meets the same file again when it resumes. A chain keeps matches open at every level:

| File | Open matches | `a0df018` and live | `34fc5ce` | Now |
|---|---|---|---|---|
| 28 KB of `x.a().a()...`, 7,000 calls | 10 a call, in the joint walk | crash | crash | read whole |
| The same, padded to 4.3 MB | 2 a call at most, one query at a time | read whole | crash | read whole |
| 69 KB of `x[0][0]...`, 23,000 levels | 3 a level, in the `uses` query alone | crash | crash | not read: `code.unanalysed`, MEDIUM |

The second row was this change's own doing. The others were there before. The live build wasn't run, but its
`lang/cursor.py` has the same walk and the same missing limit.

**The fix.** Every query runs with tree-sitter's own match limit, and a walk that reaches it raises instead of
returning part of what it found.

- **The joint walk stops at 1,024**, and each query then walks alone, with the same result. Of the samples' files,
  431 were measured and none needed more than 128.
- **A single query stops at 65,535**, where it used to crash. The file counts as not read, like one nested too
  deep, so whoever tries this gets a finding.
- **A depth limit was not enough.** Another shape opens more matches a level, and the second and third rows show
  that depth alone doesn't tell.
- **Stopping the walk early** through py-tree-sitter's progress callback crashed as well, so a walk given up is made
  to its end. A crafted file can still cost much CPU time: 109 s for one of 177 KB.

**Memory of remembered results.** A link fingerprint was kept when it had at most 256 endpoints, whatever their
length: 100 crafted files of 2 MB left 196 MB in the process. Now a result is kept only if its strings take at most
32 KB (`util/content_memo.py`), so a full memo holds 64 MB of them. The same files now leave 9 MB.

**Same output, again.** The review's two samples (239 batches, 573 versions, 532 findings) and the 200 costliest
files gave the records of `a0df018`, byte for byte.
