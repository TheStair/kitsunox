# 0050: A second recall under the headline, and records OSV widened after a release

**Date:** 2026-12-29, corrected the same day after a review
([Campaigns](#4-campaigns-and-what-quotes-can-do))
**Status:** Accepted (step 4, the two evaluation proposals of the miss hunt, as its skeptic changed
them). No rule, score or report changes.
**Code:** `evaluation/confirmed.py`, `evaluation/live.py`, `evaluation/labels.py`
(`fetch_label_set`), `evaluation/harness.py` (`sync_labels`), `cli.py` (`live quote`,
`live eval --osv-text`), `web/results.py`. Tests in `tests/evaluation/test_confirmed.py`,
`test_live.py`, `test_labels.py`, `tests/web/test_viewer_results.py`.

## Context

The live evaluation counts every release an OSV `MAL-` record observes. Two things made its one
number hard to read:

1. Many records say only that a package is malicious (GitHub's standard paragraph). When we miss
   such a release, nobody can tell whether we missed a payload or the label has none to find.
2. OSV sometimes widens an old record to every version. A release that was out before the widening
   was then left out as "projected" ([0005](0005-label-hygiene.md)), because the record's own date
   is older than the release. `@gwnshop/zapo@1.1.0`, a real miss, was hidden that way.

## Decision

### 1. Recall on records that describe a behaviour

The headline (strict truth, every labelled release) is unchanged and always comes first. Under it
the report prints the recall over the positives whose OSV text describes a behaviour. A payload is
**confirmed** by one of:

- **OSV's text describes a behaviour.** `describes_behaviour` takes out the sources' standard
  sentences (`STANDARD_TEXT`: GitHub's paragraph, "The package X was found to contain malicious
  code.", OpenSSF Package Analysis's template and three more) and asks whether 80 characters are
  left. The hunt's version took any text from a source other than GitHub as a description. That
  gives the same answer on today's 114 records, but not in general: Amazon's one-line sentence
  stands in about 5,700 records.
- **A reviewer quotes the payload:** file, line, words and the tarball's SHA-256.
  `kitsunox live quote` finds the words in the stored tarball before it records them, in an
  append-only, dated log (`LIVE/payload-quotes.jsonl`). A quote from another tarball than the
  ledger's doesn't count, and neither does one recorded after the label set.

**A rule of ours firing confirms nothing.** The hunt proposed it as a third way. The skeptic showed
it is circular: a release with a MEDIUM finding is nearly always reported, so the test could add
catches and practically never a miss.

Everything else is **unresolved**, never "clean". The report counts unresolved releases, caught and
missed, and names each one with the reason and whether we have its tarball. It also prints the
lowest value the number could have (every unresolved miss had a payload and no unresolved catch
did). If they all had one, the recall is the headline's again.

The name says what it is. It is not "recall on real malware": malware that gets a description may
be the easier kind to find.

**A description counts for the whole record,** although it may be about another version. Asking
that the describing source names the release itself would have given 79/93 = 84.9% instead of
113/171 = 66.1%. It would have dropped 44 misses, among them the 22 `ionic-insta-api-wrapper`
releases of one described series. So it isn't used.

**Where the text comes from.** Label sets have no text. `labels sync` now also writes
`labels/text/npm/<id>.json`, the ids of the records that describe a behaviour. It is a file of its
own because `LabelSet` refuses unknown fields: with a new field in it, going back to an older build
would stop Stage 1. For a set synced before this, `live eval --osv-text DIR` reads raw OSV records;
one modified after the label set counts as unknown. Without any text the report says "not measured".

### 2. A widened record is evidence about releases that were already out

For a record that only projects onto a release, `_label_history` finds the first of our label sets
in which it covers that release, and the set before it that had the record **without** that range.
The release counts if it was published by the time that earlier set was fetched. The skeptic asked
for this earlier date: the first set *with* the range can come days after the widening, and a
release published in between may be only a projection.

It stays projected when:

- the range is already in the first set that has the record. A set that lacks the record proves
  nothing, because OSV dates a record before its export has it;
- the record was wide, then narrowed, then wide again: the first time counts;
- it is npm's placeholder (`0.0.0-stage`, `0.0.1-security`). Several fall in these windows.

`osv_published` of such a release is the earlier set's date, so the timing rows and the late-label
counts don't use a date before the release existed.

### 3. Recall by record counts what the headline counts

A release reported only because of its own OSV record is a miss in the matrix, but the recall by
record and by account took it as a catch. By record now uses the matrix's answer, since the two
stand in one table. Today no labelled release is affected.

By account and in the list of missed releases it had stayed a catch at first; both follow the matrix
now, and `miss_cause` asks why no other rule reported such a release.

### 4. Campaigns, and what quotes can do

**One campaign dominates both numbers.** 39 of the 73 caught described records are one series: tiny
packages depending on `f9d6-inner` at a paste.rs URL, from four accounts (`tpflagf9d6a` to `d`), all
caught. The second number leaves out 44 other misses and keeps all 39 catches, so it gains more from
them than the headline does. The report now prints both recalls by publisher account and without the
largest campaign. A campaign is an account, without the last number or letter of a series
(`campaign_of`): a guess from names, good enough to see one attacker's share, not to attribute it. The
intervals beside the rates still take every release for independent, and the report says so.

**Quotes can't bring the number down to where it belongs.** A quote needs a stored tarball. All 8 unresolved catches
have one, 26 of the 44 unresolved misses don't. An honest reviewer who quotes everything quotable
would arrive at 122/200 = 61.0% against a headline of 54.0%, only because 26 misses can't be read. So
the number on described records rests on OSV's text alone. Quotes give a line of their own, in which
the misses that were never stored count as misses: with everything quoted, that line is the headline.

## Results (label set `20261229T054328Z`, ledgers of 2026-12-17 to 12-27 01:40Z)

| | By version | By OSV record | By account |
|---|---|---|---|
| Headline before | 121/223 = 54.3% | 76/114 = 66.7% | |
| **Headline now** | **122/226 = 54.0%** | **76/116 = 65.5%** | 39/65 = 60.0% |
| On records that describe a behaviour | 114/174 = 65.5% | 73/90 = 81.1% | 35/48 = 72.9% |
| Headline without the largest campaign | 83/187 = 44.4% | 37/77 = 48.1% | |
| Described without it | 75/135 = 55.6% | 34/51 = 66.7% | |
| Unresolved | 8/52 = 15.4% | 3/26 = 11.5% | |

- **Read the campaign rows first.** Outside one series we caught under half of the labelled releases,
  and two thirds of the described records.
- The lowest the second number could be: 114/218 = 52.3%.
- All 174 are confirmed by OSV's text. No reviewer quote exists yet.
- The three added releases are `@gwnshop/zapo@1.1.0` and `plogme@2.2.28` (missed) and
  `supunfernando-vip-baileys@0.0.15` (caught). `@emilgroup/discount-sdk`,
  `@magda/semantic-indexer-sdk` and `ionic-insta-api-wrapper@1.4.0` stay projected.
- These are the decisions made live, nearly all by step 3's rules, not a measure of today's code.

`describes_behaviour` was checked on OSV's whole npm export (226,468 records): of the 2026
records 9,111 describe a behaviour and 7,683 don't. It costs a sync 13 s on the busy VM.

## Consequences

- Whether a WhatsApp fork that follows channels is malware is still the owner's question
  ([0031](0031-unwanted-removed.md)). `zapo` and `supunfernando-vip-baileys` count because OSV names
  them; a `benign` verdict takes them out, as for any release.
- OSV's text wins even when it argues against itself: `opencode-skills-collection@5.0.14` counts as
  a confirmed miss although its record says the package is not malicious.
- A standard sentence nobody listed reads as a description, for catches and misses alike.
- The dates are only as fine as our label sets (about 20 h apart, 66 h over 12-26 to 12-29). A
  release from the minutes between OSV building an export and our fetching it could be counted
  wrongly.
- Deleting old label sets would turn widened releases back into projected ones. Nothing prunes them.
- Someone who quotes only catches could raise the line with quotes, not the second number. The report
  prints the quotes' caught and missed counts, and the unresolved list mixes both.
- A campaign spread over accounts with unrelated names is counted as several.
