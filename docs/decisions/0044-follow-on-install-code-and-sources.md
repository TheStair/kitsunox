# 0044: Follow-ons carry install code and non-registry sources (young packages only)

**Date:** 2026-12-28
**Status:** Accepted (step 4 M2, from the live misses of 2026-12-17..27). The youth bound
(`FOLLOW_ON_YOUNG`, 2 days) is the owner's lever.
**Code:** `stages/correlate.py` (`FOLLOW_ON_INSTALL`, `FOLLOW_ON_SOURCE`,
`FOLLOW_ON_YOUNG_ONLY`, `FOLLOW_ON_YOUNG`, `payload_evidence`, `ReleaseFollowOn(source=,
install=, same_code=, first_release=)`, `STAGE_VERSION` 33), `rules/follow_on.py`
(`correlate.follow-on` v3), `stages/review.py` (`dependency_account`, `follow_on_lookup`),
`ecosystems/npm/rules/install_code.py` (`same_but_literals`), `lang/javascript.py`
(`mask_literals`), `evaluation/replay.py` (the follow-on pass offline: `replay_follow_on`,
`earlier_release`, `correlated_release`, `with_follow_on`, `ReplayRecord.follow_on`); tests in
`tests/stages/test_follow_on_install.py`, `tests/stages/test_follow_on.py`,
`tests/evaluation/test_replay.py`.

## Context

Eleven of the 93 OSV-labelled live misses (`/srv/kitsunox/notes/step4/live-misses-2026-12-27.md`,
fix 3 there), and the 7 `supunfernando-baileys` releases it counts under the read policy, are
releases that keep the payload of an earlier release Kitsunox *did* report:

| Release | Earlier release, reported for | What the release kept |
|---|---|---|
| `void-lang` 1.0.3, 1.0.4, 1.0.5, 1.0.6, 1.0.8 | 1.0.2 (and 1.0.0-1.0.1): `npm.install-script-changed` MEDIUM on `scripts/install_editor_support.sh` | the same postinstall and shell script, byte for byte: it copies an extension into `~/.vscode`, `.cursor`, `.windsurf`, `.kiro`, registers a macOS app and kills Finder |
| `mtsso-token-exchange@3.4.0` | 1.0.0: `npm.install-script-code` MEDIUM on `index.js` | the same install beacon (`http://abc.11-00.top/ip-probe?...`), only `&v=1.0.0` became `&v=3.4.0` |
| `@silonxx/velo-dep-test` 1.0.10-1.0.13 | 1.0.9: `npm.dependency.non-registry` MEDIUM (`s82sym` from `https://cdn.static-img.workers.dev/t/s82sym.tgz`) | a dependency from the same host and path account, a new tarball name each release; the rule's continuity downgrade (v5, `trusted_move`) made it LOW, because the previous release used that source |
| `supunfernando-baileys` 0.0.18-0.0.26 | 0.0.17 (a follow-on of 0.0.16's forced channel follow) | rebuilt at 17.9 MB without its hook; step 3's follow-on check didn't read it (over 16 MiB) |

Stages 1-3 judge what a release *changes*, and option B (decision 0030) passes unchanged
install code; the follow-on pass (decision 0007 addendum, round 6 U) carries only a narrow
list of findings (`FOLLOW_ON_ALONE`, the destination/companion pair, `DECLARED_ONLY`), which
round 6 U kept narrow because benign packages reported once publish often.

## Options

1. **Carry install code and non-registry sources in every package.** Measured below: 925 more
   reported versions in 9.85 live days (94 a day), 10 of them malicious (the misses).
2. **Only in a young package (chosen):** the same carry, only when the follow-on's package was
   first released at most `FOLLOW_ON_YOUNG` = 2 days before it (the run's packuments,
   `RecordedFirstReleases`, as gate 1's `young` route reads them). 101 more versions in the
   same days, the same 10 malicious.
3. **Only with a malicious verdict or an OSV label.** No: the labels came after the follow-ons
   (`void-lang` MAL-2026-22191 on 12-21 14:42Z, after 1.0.8; `velo-dep-test` 12-21 01:42Z,
   `mtsso` 12-24 14:24Z, after 3.4.0), and few reports get a verdict within hours.
4. **Flip `npm.dependency.non-registry`'s downgrade in Stage 1** when the release that added
   the host was reported. Stage 1 doesn't know what Stage 4 reported; the follow-on pass does,
   so (b) is done there, as the same carry.

## Decision

Two more parts of the carry policy, in `payload_evidence` and `ReleaseFollowOn`:

- **I:** the file evidence of a MEDIUM-or-above finding of `npm.install-script-code`,
  `-changed`, `-loader`, `-exfil`, `-obfuscated` or `npm.install-download`
  (`FOLLOW_ON_INSTALL`; a LOW, explained one is never carried) is carried while the
  follow-on's install hooks still run that file (`ecosystems.npm.install.install_sources`: the
  hook's files, inline code as `package.json#scripts.<hook>.js`, what they load and spawn) and
  it is the same code: the same bytes (LF line endings aside), or the same but for its literals
  (`same_but_literals`: a JavaScript or TypeScript file of at most 1 MiB with every string,
  template text and comment masked by the parser, `lang.javascript.mask_literals`; a shell,
  PowerShell or batch script with its quoted strings masked, `lang.shell.string_spans`; any
  other file only byte for byte). A changed host is a changed literal: the same code beaconing
  elsewhere is still the code that was reported. A manifest-field item (a hook command) is
  carried while its value is unchanged, as before.
- **N:** the manifest evidence of a MEDIUM-or-above `npm.dependency.non-registry` finding
  (`FOLLOW_ON_SOURCE`) is carried while the follow-on still takes that dependency from the same
  source (`review.dependency_account`: the (host, account) of `dependency_source`, which
  `trusted_move` compares), whatever the reference.
- Both only when the follow-on's package is **young** (`FOLLOW_ON_YOUNG_ONLY`,
  `FOLLOW_ON_YOUNG` = 2 days: the smallest whole day that holds `void-lang@1.0.8`, 1.24 days
  after the package's first release at 2026-12-20 07:00Z). A package whose first release isn't
  known (no packument recorded) is not young. For an older package the lookup doesn't read the
  files for these items at all. Other carried evidence is unchanged.
- `correlate.follow-on` v3 says how such an item was compared ("still run at install,
  literals aside", "same source"). `STAGE_VERSION` 33.
- **(c) The follow-on size cap.** `supunfernando-baileys@0.0.18` (17,858,920 bytes declared,
  hookless) is within step 4's hookless partial read (32 MiB, W6), so step 4's follow-on check
  reads it; step 3's 16 MiB did not. npm's follow-on lookup now reads a hookless version up to
  `WIDE_STREAM_MAX` (137 MiB, decision 0043), as Stage 2 reads a package we reported in the
  last 14 days (the `reported` known route, decision 0042). In the 220 live runs only
  `supunfernando-baileys@0.0.18` was a follow-on not evaluated for its size, so the cost is
  about nothing. Its tarball was never captured, so `tests/stages/test_follow_on_install.py`
  holds the shape (a hooked 27 MB release read whole, its hookless 17.9 MB and 60 MB follow-ons
  read partially, the forced-follow file carried).
- **`funnel replay` runs the follow-on pass** for a version full analysis doesn't report: its
  previous release as Stage 4 left it (this run's `correlate.jsonl`, else the latest earlier
  run's within 7 days), made a reported release with this code's policy; a previous release
  not reported, or reported only as a follow-on, is first replayed as a follow-on of its own
  previous release (up to 8 back), so a chain is carried as the live pass carries it. The
  replay record says what was carried (`follow_on`). Stage 4's other rules are not run again.

## Cost

Measured with this code's `ReleaseFollowOn` over the live ledgers of 2026-12-17 05:18Z to
12-27 01:40Z (220 runs, 9.85 days; `~/m2work/scripts/measure2.py`, read-only, tarballs from the
blob store): every reported release with a severe install-code or non-registry finding (4,950)
as Stage 4 left it, its direct followers within 7 days in publish order, and the chains the
new carry makes. A follower already reported is no extra report. Some checks found a tarball
no longer on disk (401 of 4,689 checks with the carry in every package, 65 of 3,928 with the
youth bound), so the counts are a lower bound. The chosen row is the code's own count
(`measure2.py`, `FOLLOW_ON_YOUNG` in the lookup), with each package's first release taken from
the ledger (its first row without a previous release); the 1-day row is the unrestricted
extras whose package was at most 1 day old (`young.py 1`).

| Policy | Extra reported versions | A day | Packages | Malicious (OSV) |
|---|---|---|---|---|
| I and N in every package | 925 | 94 | 196 | 10 |
| **young, 2 days (chosen)** | **101** | **10.3** | **42** | **10** |
| young, 1 day | 71 | 7.2 | 35 | 8 (loses `void-lang` 1.0.6, 1.0.8) |

In every package, the largest senders are benign tools whose install code was reported once:
`instar` (142 versions, a `better-sqlite3` fix-up download), `cuelo` (47), `@tama-create/sf-tools`
(40), `gitguardex` (33), `@remnic/core` (30). Within 2 days, for each of the 42 packages I read
its hooks, description and repository and, for each carried file, its first six lines that
name a URL, process, home directory or environment variable (`out/young2.txt` beside the
script; excerpts, not whole files, and no verdicts recorded). Besides the three misses, all
look like ordinary installers and build steps: prebuilt binaries from the project's own
GitHub releases (`@asepharyana/9router`, `dot-code-cli`, `prepay-bar`), native builds
(`serengeti-mqtt`, `envoy-typescript`), agent and editor set-up (`checkinwbuddy`'s systemd
user unit, `corps-cli`, `@kinsueng/claude-serverless-xp` and its copy
`@xuanlinings/claude-serverless-web`, the same 13 KB autostart file under another scope), git
dependencies from the upstream's repository (`@salamipurple/roon-cli`; `uzair-mtx-dev`, a
WhatsApp Web library, carried for `github:WhiskeySockets/libsignal-node`): **91 versions that
look benign, 9.2 a day, unverdicted**.

**Review items:** expected none, not measured. Each extra version carries a MEDIUM
`correlate.follow-on` and its parent (the reported release before it) is reported, so by
`reporting/items.py`'s follow-on link (decision 0036) it should join the parent's item. If so,
the benign cost is releases inside items a reviewer already reads, not new items; reports per
day rise by about 10.

**Tick time:** a lookup reads the two trees only for a young package (or for other carried
file evidence): 1,042 tree reads over the 3,928 checks in the 9.85 days, about 106 a day. The
reported release's tarball is in the blob store (Stage 2 read it); the follower's may need a
download when Stage 2 didn't read it (not measured). `install_sources` and the literal mask run
on install files only (the mask on at most 1 MiB each).

**Held out (2026-12-29, decision [0052](0052-going-back-and-held-out-review.md)):** run
`20261229T054328Z-npm`, later than anything this was tuned on, gets 10 more versions of 5 packages
from the carry, all benign installers: 22.5 versions a day (7 to 53). Added to the real reports, they
make no new review item.

## Verified on the misses

`kitsunox funnel replay` with this code (`--live-dir scratch-step4/live-enforce`):
`void-lang` 1.0.3, 1.0.4, 1.0.5, 1.0.6, 1.0.8, `mtsso-token-exchange@3.4.0` and
`@silonxx/velo-dep-test` 1.0.10-1.0.13 are now reported, each by `correlate.follow-on@3` (score
3-4; enforce lets each in as a follow-on). The seven `supunfernando-baileys` releases have no
tarball on disk: 0.0.18's follow-on check runs and says its files are unavailable; the shape is
held by the fixture above.

## Consequences

- A young package's releases that keep the install code or the outside source that reported
  it are reported again, within the earlier release's review item. A release that changes the
  install code's logic is judged on its change, as before.
- Not covered: the same carry in an established package (a takeover's follow-ons keep
  reporting only through the other parts); a payload moved to another file; a follow-on of a
  release reported only for other reasons.
- `follow-on.jsonl` now holds releases reported for install code (most reported releases), so
  more followers are checked; only a young package's are read.
