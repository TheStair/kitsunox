# 0037: Campaign links from our own confirmed verdicts

**Date:** 2026-12-21
**Status:** Accepted (step 4 brief, item W23; owner question 4: seeds are our own `malicious`
verdicts only, decision 0016 intact).
**Code:** `stages/links.py` (the store, the lookup, retention), `util/sketch.py` (code
sketches), `ecosystems/npm/links.py` (npm's keys), `rules/campaign.py` (`campaign.account`,
`campaign.code`, `campaign.endpoint`), `stages/intel.py` (Stage 1 writes releases and
accounts), `stages/ast.py` + `stages/code.py` (Stage 3 writes role files), `stages/correlate.py`
(the campaign pass, `STAGE_VERSION` 32), `stages/review.py` (`StoreCampaign`: seeds from the
verdict log), `collect.py` (retention), `evaluation/links_eval.py` + `eval links` (the
DataDog replay).

## Context

Attackers publish in campaigns: one account, or several fresh accounts, push many packages
over days or weeks, often with the same install script, the same entry file or the same
collection endpoint. Analysis 4 (`notes/step4/analysis-4.md`) found that a release we caught
shares an account, a role file or a strong endpoint with dozens of DataDog samples the
pipeline missed, most of them published after it. The pipeline judges each release on its
own, so it never uses what it already knows.

The owner chose (question 4) to seed links only from our own `malicious` verdicts. OSV
records and npm takedowns stay flags after the fact (decision 0016): a report must rest on
something Kitsunox itself confirmed.

## Decision

**One store, written by the stages that see the keys** (`data/links.sqlite`, one SQLite file,
WAL):

| Table | What | Written by |
|---|---|---|
| `release` | every triaged release: package, version, published, first seen, run, `new_like` | Stage 1 (`record_links`) |
| `key`, `link_key` | account keys: the publisher (not under trusted publishing), the publisher's and the maintainers' e-mail addresses, normalised (lower case, `+tag` dropped, Gmail dots dropped and `googlemail.com` folded; no-reply, OIDC and npm's own addresses dropped) | Stage 1 |
| `file`, `code_key` | the release's **new or changed** role files (install targets, the `main`/`exports` entry, `bin` targets) of at least 30 tokens: raw SHA-256, the identifier-normalised hash, a 64-bin MinHash sketch and its 16 bands of 4 | Stage 3 (`FileKeySink`) |
| `endpoint_key` | strong endpoints in those files and in changed install-hook command lines: public IPs (in a URL or a whole quoted literal; never an OID's arcs, a private, documentation or resolver address), OAST and request-catcher hosts, quick-tunnel hosts (not a placeholder label), Discord and webhook.site webhooks, Telegram bot ids | Stage 3 |
| `seed` | our `malicious` verdicts, each span from the record that made it so to the one that undid it | Stage 4, from the verdict log on every run |

**Retention.** `collect`'s prune deletes releases first seen more than 90 days ago, with their
keys and files, except seed releases (kept for good); then keys nothing refers to.

**The lookup** (`LinkStore.links(releases, as_of)`), only against seeds known by `as_of` and
not retracted:

- **Account:** a shared account key with a seed in another package whose package was
  *new-like* (a first release, or first released at most `NEW_PACKAGE_DAYS`, 30, days
  before it), published 0 to 90 days before the release. A maintainer's long-lived account
  that published one bad release is not followed into all its other packages.
- **Code:** a role file equal to a seed's role file in another package (raw hash, or
  identifier-normalised hash), or one band shared and the sketches' Jaccard estimate
  ≥ 0.8 ("near-duplicate").
- **Endpoint:** a shared endpoint key with a seed's role file in another package.
- **Document frequency:** a code or endpoint key that 2 or more other packages have, published
  by `as_of`, that share no account key with the seed, are not seeds and are not covered by
  an OSV record by `as_of` (the run's label set), is generic (a vendored library, a public
  service) and links nothing. The release's own package doesn't count.

**The findings** (`rules/campaign.py`): `campaign.account` and `campaign.endpoint` MEDIUM 3,
`campaign.code` **LOW 1** until a week of live data bounds how often shared code links
unrelated packages. Each names the seed, its source (our verdict) and when it was recorded,
the shared key (and file), and how many days after the seed the release came.

**Same-run pass.** `correlate_run(campaign=...)` runs after the follow-on pass: every version
the first pass correlated is looked up; a linked one is correlated again with its links
(keeping what the follow-on pass carried). Then the run's reported releases are marked
`new_like` from the run's recorded packuments, so they can seed account links once a
reviewer confirms them.

## Options considered

1. **OSV labels and takedowns as seeds** (analysis 4's +48): rejected by the owner (decision
   0016). OSV labels are used only to keep a known-malicious copy from making a key look
   generic.
2. **Bottom-64 MinHash with 16 bands** (the brief): bands cut from a bottom-k list don't align
   between two files (the k smallest hashes of two similar files are different sets, so the
   i-th band holds different positions). The store uses one-permutation hashing instead: 64
   bins, the smallest hash per bin, 16 bands of 4 bins. Same size and the same Jaccard
   estimate, with bands that line up.
3. **Account links from every seed:** a compromised maintainer's account would then link every
   other package it maintains for 90 days. Only new-like seeds link by account.
4. **A document-frequency drop for account keys:** under the store's definition ("not a
   seed"), an attacker's own uncaught packages would make the attacker's account generic and
   end the links the store exists for. The new-like seed rule does the job instead.

## Consequences

- **Live seeding depends on recorded verdicts.** On this VM today there are none
  (`/srv/kitsunox/data/verdicts/` does not exist), so the store fills but links nothing until
  a reviewer records `malicious` verdicts.
- **The same-run pass can't be fed by verdicts live:** a verdict comes after the run. The
  `--pass` figure is the evaluation's upper bound (a verdict at the release), not a live
  number.
- **Enforce mode** looks up only the versions it correlates (the work set and audits); a
  dropped version linked to a seed stays dropped. Shadow mode, the deployed one, looks up
  every version.
- **Endpoints come only from role files and hook lines,** not from every file (analysis 4:
  every URL in a package linked 218 of 2,991 live releases).
- **Registry placeholders** (`0.0.1-security`, `0.0.0-stage`) are not recorded: they hold
  nothing, and a staged package's placeholder linked its siblings on the replay's proxy.

## Measurements (2026-12-21)

- **DataDog** (`eval links baseline-1217`, against step 3's `full` dump; seeds are the malicious
  samples it reports, known 2 h after release; held-out looks 6 and 7, aggregates only):
  strict +11 (9 OSV-labelled; tune +2, held +9); with the same-run pass +15 (12; tune +5,
  held +10); no benign sample linked, nothing dropped. **The brief asked for +37 (+47):
  missed.** With `campaign.code` MEDIUM the tuning half gains +10 (+13).
- **Why** (tuning half): of 222 misses, 102 share a key with some seed. 53 share it only with
  a seed published later or within the 2-hour lag (a look-back list would reach them; not
  built), 15 only by an account whose seed was not new-like, 8 only within their own package;
  of the 10 that link, 8 link by code only (LOW). The document-frequency drop blocks none.
  Analysis 4's +37 counted any link from any seed with no age limit.
- **`NEW_PACKAGE_DAYS`** (tuning half): 30, 90 and 365 days all +2; every package +12, of which
  10 have no OSV record. Kept 30.
- **Live** (offline replay of four step-3 runs): no change, 0 `campaign.*` fires, because
  there are no verdicts. Stress proxy (every report taken as a malicious verdict an hour
  later): 13, 11 and 9 releases linked in the next three runs, all new packages of one porting
  organisation's account; with the OSV-labelled reports as seeds, 0. Store: ~57 MB a day
  (~5 GB at 90 days). The rest is in `docs/evaluation.md` and the dev log.

## Addendum 2026-12-21: step 4 review fixes

- **First owner** (`campaign.code` v2, `campaign.endpoint` v2). A code or endpoint key that
  the release's own package already had, in a release published before the seed's, links
  nothing: the seed copied it from that package. A typosquat that copies the victim's entry
  file names the victim's own server, and the victim's next release linked to "the endpoint
  of a confirmed malicious package" (the document-frequency drop saw only one other package,
  the victim). Account links are unchanged (their own age and new-like rules apply).
- **`eval links` cache.** The cached key store's name now hashes the key code itself
  (`keys_code`: the source of `ecosystems.npm.links`, `util.sketch`, `stages.links` and
  `evaluation.links_eval`, with `KEYS_VERSION` 2 and `NEW_PACKAGE_DAYS`): a changed
  `MIN_TOKENS`, band count, normalisation or extractor reused stale keys before. A store whose
  samples had a missing base is rebuilt when the cache now holds one of the first 20 of those
  bases (`BASE_CHECKS`): their role files were all read as new.
- **Seeds from the tuning half only.** A held-out sample never seeds (`initial_seeds`, and
  never in turn): the tuning half's gains above were partly seeded by held-out samples, so
  they read what the held-out half knew. The numbers above were measured before this fix and
  are not re-measured here (a run rebuilds the key store, ~40 minutes); the strict tuning
  gain (+2) can only stay or fall.
- **Sketch tokens.** `util.sketch`'s tokeniser no longer reads an unclosed comment, string or
  template quadratically; an unclosed one is now one token to the end of its line or file, so
  a malformed file's sketch and link keys can differ from those the W23 store recorded.

## Addendum 2026-12-24: Fix loop F8 (first owner from history, the campaign pass and follow-ons)

- **U9-4, `campaign.code` v3, `campaign.endpoint` v3, `KEYS_VERSION` 3.** The first-owner
  rule (2026-12-21) needed the store to hold an earlier release of the victim with the copied
  code; the store keeps only the new or changed role files of releases Stage 3 read, for 90
  days, so a typosquat seed that copied a victim's entry file still linked the victim's next
  release. Stage 3 now records with each changed role file the same path's file in the
  previous release (`PriorKeys`: publish time, sketch, endpoints; never linked on, pruned with
  the file), and the first-owner test also reads those: published before the seed with the
  seed's code (equal, or near at Jaccard 0.8) or endpoint, the key is the package's own.
  Options rejected: storing the previous release as a release of its own (its row would be
  pruned by its old publish time at the next prune, and it would count in the
  document-frequency drop); taking ownership from the package's age alone (a long-lived
  package taken over to carry a worm's payload would be spared). Limits: the same path only,
  and only when Stage 3 had the previous release's files; a taken-over victim whose payload
  is appended to its own file near-matches its previous version by code (the endpoint the
  payload adds still links).
- **U9-5.** The campaign pass re-entered a version into the follow-on index without the
  evidence it carried as a follow-on, so the next run's follow-on of it carried nothing. It
  passes the version's `FollowOn` now. `STAGE_VERSION` stays 32: no decision changes.

Not measured (no `eval links` or replay in the fix loop; the key store rebuilds with
`KEYS_VERSION` 3). Details: [stages/correlate.md](../stages/correlate.md#fix-loop-f8-2026-12-24).
