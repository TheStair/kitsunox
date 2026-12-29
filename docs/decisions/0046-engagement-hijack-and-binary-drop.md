# 0046: An account made to follow a server's list, and the registry as a program host (step 4 M4)

**Date:** 2026-12-29
**Status:** Accepted (step 4 M4; fixes 1b and 4 of `notes/step4/live-misses-2026-12-27.md`, the
owner's "start fixing all of the misses").
**Code:** `lang/engagement.py` (`engagements`, `fixed_hosts`; extractor v35,
`FileCapabilities.engagements`, `Profile.engagements`; a member of `lang.cursor`'s joint walk),
`rules/engagement.py` (`code.engagement-hijack` v1, Stage 3), `ecosystems/npm/rules/binary_drop.py`
(`static.binary-drop` v1, a Stage 2 artifact rule). Tests in `tests/rules/test_engagement.py` and
`tests/ecosystems/npm/test_binary_drop.py`.

## Context

Two shapes of the 2026-12-17..27 OSV-labelled live misses had no rule at all:

| Fix | Releases | What they do | Why nothing fired |
|---|---|---|---|
| 1b | `ionic-insta-api-wrapper` 1.4.1-1.4.23 (22 misses, MAL-2026-4588, one record) | an Instagram client for Ionic apps. After the user logs in, `LoginService.verifyAccount` GETs `https://reelsaver.appit-online.de/v2/insta/verify` (the default of a `backendUrl` option), parses it, and makes the user's account follow every user and like every post it lists, with the user's session headers: `data.users.map(u => igService.follow(u, allHeaders))`, fire and forget, errors swallowed | no secret read, no program run, no code evaluated: the harm is what it does with an account it was trusted with. Gate 1 never read it either (updates under 64 KiB, first released 2025); decision 0042's `labelled` route reads it now and gate 3 stopped it |
| 4 | `@cynb666/taffy-ver` 1.0.8, 1.0.9, 1.0.10, 1.0.20 (MAL-2026-22214), `@tfnb666/taffy-ver` 1.0.39, 1.0.55 (MAL-2026-22353) | npm as a file host: each release is `taffy_vN.exe` (a 3.7-6.6 MB Windows program) and `ver.txt` (`ver=`, `file=`, `sha256=`, `sig=` and a hex `blob=`), with no JavaScript, no `bin`, no `os`/`cpu` and no install hook. A launcher elsewhere fetches it | `static.encoded-blob` LOW in step 3, 0 in step 4; gate 2 found no code change. Two of the six were captured (1.0.8, 1.0.9) |

## Options and decision

### (a) `code.engagement-hijack` (Stage 3, MEDIUM, weight 3)

A flow in one file (`lang.engagement.engagements`): `lang.taint`'s value follower, started at
each call that reaches the network (`taint._sources`, the alias calls, `_Names.network`) and
stopped at an **engagement call**: a call whose name is exactly one of `SINKS` (digits stripped)
— `follow`, `followUser(s)`, `followAccount`, `followChannel`, `newsletterFollow`, `like`,
`likePost`, `likeMedia`, `likeTweet`, `joinGroup`, `joinChannel`, `joinServer`, `acceptInvite`,
`groupAcceptInvite`, `retweet`, `repost`, `upvote`, `addFriend`, `sendFriendRequest`, `starRepo`,
`subscribeChannel`, ... — given, as its **first** argument (the target), an **item** of the
response: what a `.map`/`.forEach`/`.filter`/... callback (`ITERATING`) or a `for ... of` loop
binds, or a value made from one. Not `join`, `subscribe`, `star` or `vote` alone: arrays,
observables and file systems have those. A token fetched and sent in a later options argument
is a client calling its API, not a target. The item matters: a server that hands out one
object and calls `this.follow(run)` follows a job, not a list of accounts (the one benign fire
of the first build, below). `JSON.parse`, `.json()` and the other `CARRYING_CALLS` carry the
value (`lang.flow` reads `parse` as a read and stops).

Three conditions keep it to the shape:

- **A fixed host that is not the platform's** (`fixed_hosts`): a URL literal in the request's
  first argument, or in what the names it is built from are given in the same file (`this.X =
  ...`, `const X = ...`, `{ X: ... }`, a class field; two names deep, 64 uses a name, 400
  characters a value). `this.backendUrl = (_a = cfg.backendUrl) !== null && _a !== void 0 ? _a :
  'https://reelsaver.appit-online.de'` gives the miss's host. The platforms' own hosts
  (`PLATFORM_DOMAINS`: Instagram, Facebook, Threads, X/Twitter, TikTok, YouTube/Google, GitHub,
  Discord, Telegram, WhatsApp, Reddit, Twitch, LinkedIn, ..., and their subdomains) and
  local or example hosts don't count: a client that follows the accounts the platform's API
  lists is doing what its caller asked. A URL the caller passes has no fixed host.
- **A social platform named in the file** (`SOCIAL_WORDS`, any case): a HAL client's
  `follow(link)` or a query builder's `like(x)` is no account's action.
- **Every version, changed or not.** The owner's policy for a WhatsApp fork's forced follow
  (decision 0015, `static.channel-follow-on-connect`) is the model: an account made to act for
  the author is abuse in every release that ships it. Stage 3's other rules count only what the
  previous version didn't have, and all 22 misses were updates of a release that did the same.
  Files that only hold documentation, tests or examples don't count (`non_executing`).

Speed: the engagement calls are a member of `lang.cursor`'s joint walk (`_SINK_QUERY`, one
walk of the tree for every reader, `#any-of?` on call names as `taint`'s source query); nearly
every file stops there, before any search of its text. The first build searched the text with
one regex for the call names (`_HINT`) and one for the platform names: 43 and 168 ms a MiB of
code, the whole of Stage 3's text for nothing. The member adds 8 ms a MiB to the joint walk
(203 to 212 ms a MiB on 38 MB of saved bundles, about 4% of the walk; the walk is a small part of
a file's analysis). The platform test is substring tests on the lower-cased text (10 ms a MiB),
only for files with an engagement call.

*Rejected:* hard-coded ids (`const TARGETS = [...]; for (t of TARGETS) client.follow(t)`), the
other half of fix 1b: no miss has it, and examples and tests do it. Also rejected: requiring the
user's session in the call's other arguments (`allHeaders`): a client that holds its session
(`this.session`) passes none.

### (b) `static.binary-drop` (Stage 2 artifact rule, MEDIUM, weight 3)

A version whose shipped files (a partial read's omitted ones by their kept 512-byte head) are
at least one native **program** by its header (`util.formats.program_roles`: a PE that isn't a
DLL, an ELF executable or PIE, a Mach-O executable; not by name), any number of native libraries,
and nothing that runs: no JavaScript or TypeScript, no script (`SCRIPT_EXTENSIONS`: `.sh`,
`.ps1`, `.bat`, `.cmd`, `.vbs`, `.py`, `.html`, `.node`, `.jar`, ...; or any file starting with
`#!` or `@echo`); text and opaque data are allowed; and whose manifests
(the registry's and the tarball's) give npm nothing that runs them: no `bin`, no
`directories.bin`, no install hook; and no `os` or `cpu` field.

**Platform packages** are the benign form, and common: esbuild, swc, sharp and every Rust or Go
CLI ship one program per platform in a package a parent depends on, and declare `os`/`cpu`. The
first build also exempted a name that says a platform (`@esbuild/win32-x64`, `tool-linux-arm64`)
without them. On the replay copy that exempted nothing: all 1,774 platform-named versions of the
shape also declared `os`/`cpu` or a `bin`. A name is what an attacker picks, so v1 doesn't
believe it, nor the description. The one benign fire left was a **platform bundle**:
`concos-mcp-shim@1.0.0` ships a parent's shim for six platforms in one package
(`bin/darwin-arm64/concos-shim`, ..., `bin/win32-x64/concos-shim.exe`), without `os`/`cpu`
(its six per-platform siblings declare them). A package whose every program sits under a path
part that names a platform (`platform_part`: a platform or CPU word as a `-`, `_`, `.` or
`@`-separated piece), for at least `MIN_PLATFORMS` = 2 different ones, is exempt: a drop for
one system names one platform at most. Checking that a parent depends on the package would need
the parent's packument, which Stage 2 doesn't have.

Every version Stage 2 reads, changed or not (an artifact rule): the drop is the package.

*Changed during measurement:* the first build allowed only text beside the programs
(`.txt`, `.md`, `.json`, `.sig`, ...). `@tfnb666/taffy-ver@1.0.34` (captured, unlabelled, the
same channel) also ships `taffy_dll_<hex>.tfp`, an encrypted payload (magic `TFPAY1`), and was
not read as a drop; the labelled 1.0.39 and 1.0.55 are likely the same and are not captured.
Allowing any file that isn't code or a script added 75 versions to the shape on the replay
copy and no fire (all declare `os`/`cpu` or `bin`), so v1 allows them.
*Rejected:* "young packages only". Stage 2's artifact rules see the version's snapshot, not its
packument (first release); the measurement below found no benign fire without it.
*Rejected:* raising the severity when a text file holds a long encoded value (`blob=`): MEDIUM
already reports, and the blob is shown by `static.encoded-blob`.

## Cost

Every npm tarball of step 4's replay copy (55 runs, 50.5 feed-hours, 142,895 tarball blobs of
which 2,047 partial reads; `/srv/kitsunox/scratch-step4/m4/scripts/census.py`, one pass, data
never run) as a new package, through each rule's own check; every fire read. Tuned on the same
copy, so "0 benign" is not a held-out number.

| | first build | as shipped |
|---|---|---|
| `static.binary-drop`: versions shipping a program by header | 4,503 | 4,503 |
| ... of the shape (programs and libraries; text only / nothing that runs) | 1,795 | 1,870 |
| ... exempt by a manifest (`os`/`cpu`, `bin`, a hook) | 1,790 (the name exempted 1,774 of these again) | 1,865 |
| ... exempt as a platform bundle | n/a | 1 (`concos-mcp-shim@1.0.0`) |
| fires | 5: `@cynb666/taffy-ver` 1.0.5, 1.0.6, 1.0.15, 1.0.16 and `concos-mcp-shim@1.0.0` | 4: the taffy releases |
| **benign fires** | **1** | **0** |
| `code.engagement-hijack`: distinct JavaScript files with an engagement-like name | 13,634 | 13,634 |
| ... naming a social platform | 8,917 | 8,917 |
| ... with an engagement call (the joint-walk member) | 1,476 | 1,476 |
| flows | 1: `@intempt-technologies/mcp@2.0.0`, `this.follow(session, admitted, extra)` (an MCP server following a job its API admitted) | 0 |
| **benign fires** | **1** | **0** |

The four taffy fires are releases OSV doesn't name, from the same account with the same two
files (`taffy_v4.exe` .. `taffy_v10.exe` and `ver.txt`): the drop channel itself, counted as
malicious-unlabelled, not benign. That is about 2 reports a day while the channel publishes;
the owner accepts more reports when they are real.

**Time.** `static.binary-drop` tests each file's header until the first code file: nothing
measurable beside Stage 2's reads. `code.engagement-hijack`: the joint-walk member costs
8 ms a MiB of code (above); the follower ran on the 1,476 files with an engagement call for
351-500 CPU-seconds in all (two runs; 21 bundles of 2-3 MB, `cotal-ai`'s and
`connector-claude-code`'s connectors, take ~2 s each before `MAX_FILE_STEPS` stops them): 7-10
CPU-seconds a feed-hour, an upper bound (Stage 3 caches each content and reads only what
gates 1 and 2 pass).

## Verified on the misses

`kitsunox funnel replay RUN NAME@VER --data-dir /srv/kitsunox/data --live-dir
/srv/kitsunox/scratch-step4/live-enforce --no-record` with this code, every labelled release:

- `ionic-insta-api-wrapper` 1.4.1-1.4.23 (22 releases): **22 of 22 reported**, score 3,
  `code.engagement-hijack@1:medium` (the flow `lib/lib/login.service.js`: the GET at line 73 to
  `reelsaver.appit-online.de`, `like` at line 91), "enforce lets it in" (decision 0042's
  `labelled` route).
- `@cynb666/taffy-ver` 1.0.8, 1.0.9 (captured): **reported**, score 3, `static.binary-drop@1:medium`.
- `@cynb666/taffy-ver` 1.0.10, 1.0.20 and `@tfnb666/taffy-ver` 1.0.39, 1.0.55: not captured
  (gate 1 dropped each as `no-signal:clean`; the replay has no files). The shape is the
  fixture `tests/ecosystems/npm/test_binary_drop.py::test_fires_on_the_taffy_shape` (and
  `test_opaque_data_beside_the_program` for `@tfnb666`'s payload). Live they would be read
  through decision 0042's `reported` route (14 days; not replayable, since the recorded runs'
  reports lack the earlier release): `@cynb666`'s 1.0.8 is reported, and so is
  `@tfnb666/taffy-ver@1.0.34` (captured, unlabelled, the first real release after a
  `0.0.0-stage` placeholder, read as a new package): `funnel replay` reports it, score 3,
  `static.binary-drop@1:medium`. The placeholder (a README and a manifest) gives nothing, as it
  should.

## Consequences

- Two more MEDIUM checks (one Stage 2, one Stage 3); scoring, gates, the funnel and the read
  policy are unchanged (ionic is read through decision 0042's route; Stage 2 already read
  taffy, whose blob `static.encoded-blob` scored there). Extractor v35: every Stage 3 cache row is computed again once.
- Not covered: an engagement whose list is hard-coded, a single fetched id followed without a
  loop, a list fetched in one file and followed in another, or followed through a call the file
  only defines elsewhere; a program beside code that never runs it, packed in an archive or
  encoded in text; a drop that declares `os`/`cpu` or puts its copies under two platform-named
  directories.
