# 0038: One package's content never fails a stage: per-package guards

**Date:** 2026-12-24
**Status:** Accepted (fix loop F1: review of #6 R6-1 to R6-6, review of #8 R8-1, ultrareview
#9 U9-7 and U9-8, known issues K-4 and K-5).
**Code:** `core/guard.py` (`guarded`, `unanalysed`, the `<stage>.unanalysed` ids),
`core/rules.py` (`run_rules`, Stage 1), `stages/static.py` (Stage 2: file, artifact and gate 2
reading), `stages/ast.py` + `rules/unanalysed.py` (Stage 3: the extractor, the rules, the link
store), `stages/correlate.py` + `stages/gitdeps.py` (Stage 4), `util/jsonsafe.py` (JSON from
package content).

## Context

The reviews found inputs a few kilobytes long that raised out of a rule or the extractor
(`int()` on a 5,000-digit char code, `RecursionError` on a 3,000-term `+` chain or a
`package.json` nested 100,000 deep, pydantic refusing a manifest nested 300 deep) or ran for
minutes to hours (quadratic regexes in Stage 2, `VOLATILE`, a split scanned against every
verbatim span, one regex per alias). A raise failed the whole stage for the run: every other
package of the tick was then not analysed, and the run retried the same crash on every tick.
A publisher who wants a release ignored only has to ship one such file, and a raise anywhere
also hides every other release of the run.

Each reader is fixed at its root (iterative, bounded or linear; the stage docs list them). A
search for every other recursive helper package content reaches (`lang/`, `util/`, the npm
readers) found more; they are bounded too. But a fix per reader can't prove there is no next
one.

## Decision

**Every place a stage runs package-content analysis is guarded per package:** each Stage 1
rule (`run_rules`), each Stage 2 file rule and artifact rule, gate 2's reading of a version
(`_facts`, `LoadedFiles`, the code diff), each Stage 3 file's extraction
(`CapabilityCache.get`), a version's reading and each Stage 3 rule, the link store's calls,
each Stage 4 rule and a git dependency's inner analysis. An exception there becomes that
version's finding:

- `metadata.unanalysed`, `static.unanalysed`, `code.unanalysed`, `correlate.unanalysed`:
  **MEDIUM, weight 3** ("Part of the package could not be analysed"), with the rule or step
  and the error (type and message, at most 200 characters). It counts as signal, so gate 2
  and gate 3 pass the version (decision 0030) and the report shows it. Input that makes the
  analysis fail is crafted far more often than not; it is never read as "clean".
- A file the extractor could not read whole (`FileCapabilities.unread`: an exception, a tree
  nested deeper than tree-sitter's query depth, folded strings over the fold budget) is
  Stage 3's `code.unanalysed` rule: MEDIUM when the version shipped it new or changed, LOW
  (weight 1) when the previous release shipped the same bytes. A failed file is not cached;
  the next run tries again.
- **Not caught:** `DiskSpaceError` (a full disk crashes the VM; the stage stops, decision
  0027) and `FetchError`, so `TransientFetchError` (network failures are retried, never
  skipped, decision 0009). Both pass through every guard as before.
- JSON from package content is read with `util.jsonsafe.loads`: what `json.loads` can't
  nest is read with its containers past `MAX_JSON_DEPTH` (128) cut to `null`, long integers
  as doubles (as `JSON.parse` reads them). Manifests stored in records (`Packument.snapshot`,
  a git dependency's) are cut the same way, so a record always validates and serialises.

Options considered: (1) catch at the stage runner and record the package as failed, as
Stage 0 does (`skipped.jsonl`): the package drops out of analysis, the very result the
attacker wants; (2) fix each reader only: no proof there is no next one; (3) guard per rule
and give a finding (chosen): the other rules still run on the version, and the version is
reported for what made the analysis fail.

## Consequences

- A rule bug that raises on many benign releases now makes them MEDIUM instead of failing
  the run. That is loud (a new `*.unanalysed` rule id in the reports and the daily summary)
  and the guard's text names the rule, so it is found quickly; before, it stopped the stage.
- Not measured on live data (the fix loop runs no evaluation). The `*.unanalysed` findings
  can only add reports. The fold budget (16 M characters a file, or twice its size) is far
  over what a bundle folds; a file over it is LOW when the previous release shipped it.
- Rule versions: `code.unanalysed` v1, and see the stage docs for what moved with the root
  fixes (extractor 21, install fingerprint 5, gates 7).

## Addendum (2026-12-24, fix loop F2): budgets that read conservatively

The review of #8 (R8-5 to R8-8, R8-14 to R8-16) and ultrareview #9 (U9-9) found readers whose
time or memory grew with the product of two counts in one file or package: sites x
declarations (`static.html-redirector`), assignments x file (`static.self-publish`), seeds x
prefix (`agent_writes`), calls x what their names hold (`program_uses`, `payloads`), writes x
file (`remote_evals`' write-then-load), uses x programs (`code.shipped-exe-run`), nesting x
size (`at_load`'s bound values). None raised, so the guard didn't apply: they stalled a stage
(minutes to hours for one crafted package) or held gigabytes. Each is fixed at its root by
reading the repeated part once (an index or a memo), with the same results on every input
the old reading finished on (generated-input tests compare old and new where the reading is
exact). Where no index removes the repetition, a budget does, under this decision's rule:
**a budget spent is never read as "nothing found".**

- **Argument walks** (`decoded_payloads`, `program_uses`): calls nested in calls' arguments,
  thousands deep, still walk each other's nodes. Each walk has a budget of nodes per file
  (`lang.work.Work`: 2 M, or twice the file's bytes); a file that spends it stops being read
  there and is not read whole (`FileCapabilities.unread`: "its calls' arguments are over the
  reading budget"), so it is `code.unanalysed`, MEDIUM when new or changed. Extractor 22.
- **Pairs of uses and shipped programs** (`code.shipped-exe-run` v3): matched through an
  index of what names each program; at most `MAX_PAIRS` (100,000) name-matching pairs are
  compared per version. Past it the rule stops and counts the pair it stopped at, unchecked
  (not "handed over as data", not "the previous release ran it"), and the explanation says
  so: a package needs thousands of programs and uses that all name each other to get there.
  The previous release's known pairs are cut the same way, which can only make more pairs
  count as new.
- **Long bound values** (`npm.canary-callback` v6): a value over 4 KiB is not decoded; its
  bytes are searched for the client words once per file, so it still counts as the client it
  holds.

Rejected: a time limit per file (non-deterministic, decision 0001's reproducibility) and
returning early from `payloads` once the decode budget is spent (the review's suggestion):
the next sink's fold reading (`eval(atob("..."))`) is still read today, and a crafted file
could otherwise spend the budget on junk to hide it; the spent budget now only stops the
literal reading, and each sink's walk is cheap.

Not measured on live data (the fix loop runs no evaluation); the budgets are far over what
ordinary files use, and `tests/lang/test_linear_readers.py` and
`tests/rules/test_linear_rules.py` hold each crafted input under a loose time bound.

## Addendum (2026-12-24, fix loop F3): a cap chooses, it never hides

Ultrareview #9 (U9-1) and the review of #8 (R8-9) found two places where a limit read as
"nothing there":

- **Too deep to read** (`lang.javascript.network_at_load`, `npm.canary-callback` v7): a file
  nested past `MAX_QUERY_DEPTH` was the stand-in tree, so "no network call at load", while a
  file too large to parse already counted as one. It now counts as reaching the network, under
  this decision's rule: what is not read is treated as possibly matching. The rule still needs
  a canary host outside a comment, so this adds no report for an ordinary deep file.
- **The flows' source cap** (`lang.taint`, extractor v23): only the first `MAX_SOURCES` (16)
  sources by byte position were followed, so harmless network calls or secret reads placed
  ahead of a payload hid it, with no sign the file was cut. A cap is still needed (each source
  is a follower run in a shared step budget), but it now chooses: the whole environment and
  credential files first, then sources that run at load, then from both ends of the file in
  turn. Rejected: raising the cap alone (padding scales with it), marking every file over the
  cap unread (most SDK bundles have more than 16 network calls: `code.unanalysed` noise), and a
  per-source budget (a decoy can still spend the file's steps; the order puts the likely payload
  first instead). Known limit: a file with more than 16 sources of the top kind, all at load
  and ahead of the payload from both ends, still hides it ([ast.md known
  limits](../stages/ast.md#known-limits)).

Not measured on live data (the fix loop runs no replay).

## Addendum (2026-12-24, fix loop F4): new readers keep the rule

The readers fix loop F4 added (`lang.callee`, a sink's parameter followed to its call sites,
`run_commands`' scopes, `util.formats.program_roles`) follow this decision and the F2/F3
addenda: a parameter is followed to at most `MAX_CALL_SITES` (8) call sites, chosen long
string literals first, so decoy calls don't push the encoded one out; its enclosing function
is found through an index of the file's parameters (every step counts against the file's
`Work`), not by climbing the tree; a name `run_commands` can't scope within `MAX_SCOPE_CLIMB`
levels keeps every value (as before F4); a program header too short to read believes no
name's claim. None of them raises on a file's content: each walks iteratively and indexes
bytes only within the content it has.

## Addendum (2026-12-24, fix loop F5): static rules read where code runs

Fix loop F5 replaced two "does the file have X anywhere" tests with "does the code that runs
have X" (`static.html-redirector` v4: a library's sites count only at load; extractor v25's
`agent_writes`: a write through a helper runs at load when the call handing it the path
does). Both narrow on evidence of where code runs, so both follow this decision's rule for
what can't be read:

- **`static.html-redirector`**: the at-load test (`lang.at_load.load_reach`, `browser`
  form) treats a chain of functions past `MAX_DEPTH` as running and a file nested past
  `MAX_QUERY_DEPTH` as running everywhere; the text is parsed once and only matched sites are
  asked. A page, an SVG and a script that exports nothing keep v2's reading (every site).
- **`agent_writes`**: `lang.flow.reaches_write(..., accept=...)` follows a value per call into
  a defined function; if that search gives up (`MAX_STEPS`, `MAX_REFERENCES`), the file is
  read by the plain search as before v25, so a budget spent never turns an at-load write into
  "not at load".
- New readers in `static.self-publish` v3 (declared commands, aliases, the writes' argument
  windows, spread and `Object.assign` copies) are single passes; a copy's object is read to
  its next brace (`[^;{}]{0,300}`), so adversarial text stays linear (tests bound 20,000
  aliased calls and spreads, and a 200,000-character identifier against the new home branch).

Rejected: exempting a whole file by a marker (v3's `MODULE_EXPORTS` skip: one export line hid
a top-level redirect, U9-3), skipping `bin` files for `code.agent-config-write` (a bin-only
package's default entry that rewrites the agent's settings is the shape; the reported local
proxy is answered by its loopback host instead), and skipping self-publish writes into
subdirectories (the spam that writes copies under made-up names does that). Not measured on
live data (the fix loop runs no replay).

## Addendum (2026-12-24, fix loop F7): the extractor's own caps

The review of #6 (R6-8, R6-9) found two more caps that read as "nothing more there", both in
what the extractor keeps per file:

- **Folded strings** (`code.folded-indicator`): the first 256 distinct values, 64 KiB, 4,096
  characters each, from the first 20,000 fold roots. 256 cheap folds, 17 large ones, or a
  4 KiB prefix before the payload hid it. The caps now only choose what is kept whole: past
  them, the parts of folded values around a word an indicator needs (`INDICATOR_ANCHORS`, a
  superset of the patterns' words that a test checks) are kept as excerpts, at most 256; more
  makes the file unread (`EXCERPTS_UNREAD`, `code.unanalysed`), and the roots tried are the
  first and the last 10,000. Rejected: running the rule's patterns inside the extractor (the
  cached extractor results would then depend on Stage 2's rule versions) and raising the caps
  (padding scales with them).
- **Relative loads** (`code_files`): the first 256 distinct specifiers. Now a budget of 1 MiB
  of specifier text; a file over it is unread (`LOADS_UNREAD`). Rejected: counting only
  resolved targets (the extractor doesn't see the tree), and marking a file over 256 unread
  (icon packages re-export 10,000 files).

The same reading applies to content: a loaded file that only looks binary is parsed as code
unless a binary format really starts it ([0033, F7](0033-file-type-vs-contents.md)). Not
measured on live data (the fix loop runs no replay).

## Addendum (2026-12-24, review round 1 of the fix loop): the fixes' own costs and caps

A review of the F1-F8 fixes found that several of them broke this decision's rule in new code:

- **Memos that were missing or too big.** `_Names.function`/`value` (F3) fanned out over every
  argument of every binding with no memo (28 s for 6.5 KB); `_call_site_arguments` (F4) sorted
  every call site per sink (30 s for 170 KB); `_Scopes` (F4) climbed every value's scope per
  call (20 s for 100 KB); `ExportReach` (F8) rescanned the file per `npx` site. Each is now
  memoised (by name or node and hops, by function and index, by name and scope, by enclosing
  function), and scanning call sites counts as work. The payload walk memo (F2) held up to
  4,096 nodes per walk (1.1 KB per byte of source, several GB for a few MB, and an OOM kill is
  no exception a guard catches); nothing read the nodes, so a walk now keeps their count.
  `static.self-publish`'s `written_back` (F2/F5) kept every prefix of a target (770 MB for
  40 KB); each target now adds a bounded number of prefixes and past 1 MiB every target counts
  as written back.
- **Backtracking patterns.** The command start's assignment prefix (F4, K-1), a line start's
  `^\s*` (older), `_RENAMED` (F3) and `util.jsonsafe`'s string token (F1) were quadratic on
  crafted text; each is possessive, bounded or anchored now.
- **Caps that read as "clean".** `_Bindings` (F3) dropped a name's ninth value and its fifth
  alias silently, so the name read as no client: the eighth `d = 0;` hid `d =
  require("https")`. Past the caps a client's value is still kept, aliases are read through 64
  names, and past those the name reads as any client, the conservative reading this decision
  asks for.

Tests bound time or memory loosely (seconds; `tracemalloc` for the walk memo) against inputs
that took seconds to minutes, or GB, at `3790315`. Not measured on live data (the fix loop
runs no replay). Details: [stages/ast.md](../stages/ast.md#review-round-1-of-the-fix-loop-2026-12-24),
[stages/static.md](../stages/static.md#review-round-1-of-the-fix-loop-2026-12-24).

## Addendum (2026-12-24, review round 2 of the fix loop): round 1's costs, caps and cuts

A review of round 1's fixes found the same three failures this decision is about, now in
round 1's own code:

- **Costs that no budget charged.**
  - `_Bindings.bind` read every binding past a name's eighth with `reading()` (4 KB decoded,
    two regexes): a 200 KB `d=d=...` chain took 18.6 s. It now takes 0.43 s.
  - Payload walks copied their held walks' offsets and literals (779 MB for 257 KB).
  - `_Reach._handed_to` materialised a query match per call argument (+670 MB for 2 MB of
    `f(a,a,...)`).
  - The command start cost 13.8 s for six patterns on 1.2 MB of `(A=`.

  Fixes: a cheap client test (`_Clients.within`), shared walk segments, a per-name mention
  search (`at_load._Mentions`), and prefix parts that never run over a command's start.
- **Caps that read as "clean".** These are now read the conservative way this decision asks
  for:
  - An identifier past 16 binding values was dropped without marking the name. The name now
    reads as any client.
  - Round 1's prefix bounds (1,024 characters, eight assignments) hid a command after them.
    The bounds are removed.
  - `_Mentions` is capped at 20,000 mentions per name and 8 GiB of search work per file.
    Past either cap, the name reads as handed on, so its function runs.
  - A cut-off ELF head with an entry point no longer reads as a library.
  - Too many uses of a header-looking object read as a body.
- **A name decides nothing.** These are now decided by what the code does:
  - Round 1's header test said "header" by an object's name (`auth`). It now goes only by
    the object's places.
  - `load_exfil`'s options test read a later options object as the vendor's own unless it
    held a host key. Now only options it reads whole can keep the cut.
  - `self-publish`'s tie read only the nearest `name =`. It now reads the stringify's whole
    statement.

Found while fixing round2-15 (pre-existing since F3): word and client offsets were taken from
`root.text`, which starts at the first token, so a file starting with blank lines lost its
flows. Offsets now add `root.start_byte`.

Tests bound time loosely (seconds) and memory with `tracemalloc`, against the review's inputs.
Not measured on live data (the fix loop runs no replay). Details:
[stages/ast.md](../stages/ast.md#review-round-2-of-the-fix-loop-2026-12-24),
[stages/static.md](../stages/static.md#review-round-2-of-the-fix-loop-2026-12-24).

## Addendum (2026-12-24, review round 3 of the fix loop): round 2's caps, costs and names

A review of round 2's fixes found this decision's failures once more:

- **Costs.** `_Mentions` resolved every mention per call (quadratic in functions of one
  name), `taint._mentions` searched the file per option name, `ExportReach` built a `Folder`
  per `require(x)` (24 s for 4,000), `funnel._built_reads` re-read overlapping matches, and
  `self-publish`'s lexemes backtracked over an unterminated string (minutes for 100,000
  quotes). Each is linear now: memoised nodes, the shared word index, one `Folder` per file,
  in-order scanning, possessive lexemes.
- **A cap that read as "run".** Past `MAX_MENTIONS` a name read as handed to the root, so
  every function of a common name in a large bundle ran (noise). Mentions are now read lazily
  until enough sites are found; only the search caps still read conservatively.
- **Names decided again.** Round 2 decided headers by places, but a place it didn't know read
  as "no body", and `setHeaders` counted by name. Every use must now be known to send
  nothing or to be a header; an unknown place is a body. Wrapping calls (`connect`, `lazy`,
  `freeze`) counted by name anywhere; they count now only in a page and from their library.
  A loopback port, a `--prefix` substitution and a `location=` line in text are now read by
  what they hold or where they run, not their shape.
- **Too deep or too large reads conservatively:** more than four option arguments, two alias
  hops for a header, 512 open brackets for a stringify's statement, 64 port bindings and 64
  `exports` targets all read the way that keeps recall.

Tests bound time loosely (seconds) against the review's inputs. Not measured on live data
(the fix loop runs no replay). Details:
[stages/ast.md](../stages/ast.md#review-round-3-of-the-fix-loop-2026-12-24),
[stages/static.md](../stages/static.md#review-round-3-of-the-fix-loop-2026-12-24).

## Addendum (2026-12-25): round 3's "unknown place is a body", measured

The loop's measurement (devlog 2026-12-24) found the cost of round 3's rule that a use of a
header object the reader doesn't know is a body: tree-sitter writes `h[k] ??= v` (and `||=`,
`&&=`, `+=`) as an `augmented_assignment_expression`, which `_place` didn't know, so a
benign MCP server's own bearer token in a header object given a default `Content-Type`
became `code.load-exfil` MEDIUM (`acoe-fireflink-mcp@1.0.0`). The rule stays: an unknown
place is still a body. What changed is that these assignments are known places, read like
`=` (`code.load-exfil` v6, extractor v30). Options considered: make an assignment of any
kind neutral (chosen: it sends nothing, whichever operator), or go back to round 2's "header
unless known to be a body" (rejected: that is the decoy round 3 closed). In the same change
`code.remote-eval` v2 reads `eval` as the global one only and a URL's `searchParams` as no
request, two names that were decided by their spelling. Details:
[stages/ast.md](../stages/ast.md#regressions-the-fix-loops-measurement-found-2026-12-25).
A review of that change (extractor v31) found both narrowings too wide and widened them
back: the global object is also a name the file gives it, a chain or choice of its names
and an object holding the global `eval`, and a client the file itself keeps under
`searchParams` or `URLSearchParams` still is one. Details:
[stages/ast.md](../stages/ast.md#review-of-the-measured-regressions-2026-12-25-extractor-v31).
