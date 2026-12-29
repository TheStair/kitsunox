# 0049: Channel follows through helpers, server-chosen redirects, and the release after a named one

**Date:** 2026-12-29, corrected the same day after two reviews
([below](#after-the-reviews-2026-12-29))
**Status:** Accepted (step 4, three proposals of the miss hunt, each as its skeptic changed it).
**Code:** `rules/channels.py` (`static.channel-follow-on-connect` v3), `lang/listeners.py`,
`ecosystems/npm/rules/hosted_page.py` (`static.html-redirector` v8), `lang/answers.py`,
`ecosystems/npm/rules/correlate.py` (`npm.known-malware.previous` v1), `stages/intel.py`
(`limit_known_previous`), `evaluation/live.py` and `funnel_eval.py` (`self_known_only`). Tests in
`tests/rules/test_channels.py`, `tests/lang/test_answers.py`,
`tests/ecosystems/npm/test_server_chosen.py`, `tests/ecosystems/npm/test_rules_correlate.py`.

## Context

The hunt of 2026-12-29 read releases that neither OSV nor Kitsunox had named, and found two with a
confirmed behaviour that the current code doesn't report:

- `@gwnshop/zapo@1.1.0`, a WhatsApp client, makes the user's account follow three fixed channels
  (`dist/client/WaClient.js:54`, `await newsletter.follow(jid)`), and does it again every 60 s. A
  listener at line 157 starts it, through a method. The channel rule knew other names for the call,
  only the event `connection.update`, and looked for it at most 1,200 characters before the call.
- `z123-gate@1.0.4`, a script for web pages, asks `https://hk.z123.space` for an address
  (`fly.js:305`) and goes there (`fly.js:739`). `static.html-redirector` needs a destination
  written in the package.

OSV had named the release before each of them, and nothing looked at that.

## Decision

### 1. `static.channel-follow-on-connect` v3

- **More names, a short list:** `follow(...)` and `joinNewsletter`, `joinChannel`, `joinGroup`,
  with a fixed channel id or link as the first argument, as for the names before. The hunt wanted
  any name with "follow", "join" or "subscribe". The skeptic's list is used: `socket.join(room)`
  is an ordinary call, and `subscribeNewsletterUpdates(jid)` only receives updates.
- **More connect events** (`connect`, `connection`, `open`, `ready`, `authenticated`, ..., also held
  in a constant), and **no window when a helper makes the call.** The skeptic asked for a
  connect event or a timer anywhere in the file. The rule asks more: that it *starts* the follow,
  through the functions around the call (`lang/listeners.py`). A file with an
  unrelated timer and a helper the user calls therefore gives nothing. Both forms agree on all 24
  releases with such a call that we have stored, so the stricter one costs nothing known. The
  report shows both lines, the follow and what starts it. The same answer now also decides close
  by: a timer just before a named method that nothing starts doesn't count.
- The opt-in exemption also holds in front of any call on the way.
- `@rijalganzzisbackk/newsletter` (a documented helper) stays LOW.

**Whether such a fork is malware is still the owner's open question.** Decision
[0031](0031-unwanted-removed.md) and `viewer.md` count it as benign, OSV as malware, and this note
changes neither. Under 0031 a report on `@gwnshop/zapo` is a false positive.

### 2. `static.html-redirector` v8: the server chooses the destination

The skeptic's condition for building this was that the rule describes the behaviour. It does: in
one file of at most 64 KiB, `lang.answers.server_chosen` follows

1. a literal URL of an outside host into a request,
2. a request's answer into a navigation, unless the address starts on the page's own site
   (`"/" + v.latest`, `"#" + id`, `location.pathname + ...`) or names another whole
   (`"https://host/?code=" + code`),
3. and that navigation back to code that runs by itself, not only from a visitor's click or a
   submitted form. A click anywhere on the page is not such a choice.

It reuses the value follower of `lang.taint` and the reach of `lang.at_load`, and adds what this
shape needs: values passed through callbacks, any number of steps, and the difference between a
visitor's events and the page's own. All three scripts of `z123-gate@1.0.4` match, the two
minified ones too.

**Where this differs from the skeptic.** It asked to keep the hunt's manifest condition as well
(no entry fields, no dependencies), and warned that one line in `package.json` avoids it. The rule
doesn't have it. Step 3 separates the benign case the condition was there for: `buy-relay-widget`
asks its server for an address when the page loads, but goes there only when its button is clicked.
None of the 10 packages the hunt's cheap check fired on match, and the only benign match in
the 76,409 tarballs was `@tap-payments/connect-v2`, a payment component in a minified library whose
one-letter names made it look started. In a script that exports something, names of one or two
letters now start nothing. The package must still be small (at most 8 files besides documentation).

### 3. `npm.known-malware.previous` (new, Stage 1 intel)

MEDIUM 3 when an OSV record lists the version before this one by number and no record covers this
one. Only labels synced and records published by the run's `as_of` count.

- **It may be the repair.** After a compromise of real packages, every clean release that follows
  would fire. So a release of a watched package, or one published by CI (trusted publishing; v1 also
  took provenance) as the named release before it was, is only noted (INFO). A record that gives a range ending before this release also
  gives nothing.
- **Once per package and at most 5 packages a run**, in run order. The rest get an INFO note that
  says so, and are listed in `triage.json` (`known_previous.over`).
- **Never recall against OSV.** The rule reads OSV, so a version it alone reports is
  `self_known_only`, as for `npm.known-malware.self`: not flagged where OSV decides the truth.

The CI exemption rests on four cases (two empty ones from CI, two real ones by a person). An
attacker who holds a package's CI, or who published with provenance from the start, is not reported
by this rule; such an update is still read
(decision [0042](0042-known-routes.md)).

## Measured

The rules' own code on stored tarballs, read in memory, the matched code of every new fire read
(`/srv/kitsunox/scratch-step4/huntfix/`: `wa.py`, `scan.py`, `prev.py`):

| Rule | Tarballs or releases | Fires | Of them new | Benign |
|---|---|---|---|---|
| channel v3 | all 3,217 stored releases of WhatsApp-type packages (24 have a follow of a fixed id) | 22 | 1: `@gwnshop/zapo@1.1.0` | 0 clearly; see decision 0031 above |
| channel v3 | 37,236 stored tarballs, one a package: every new package of the two runs after the hunt's window (about 3,400) and random updates. 4% of them were also in the hunt's samples | 2, both forks that force a follow | 0 | 0 |
| redirect v8 (its new shape) | the same 37,236, of them 19,164 small packages | 0 | 0 | 0 |
| redirect v8 (its new shape) | the hunt's own population, 39,173 new packages | 0 | 0 | 0 |
| previous v1 | 1,001,561 updates in 220 ledgers (9.9 days), each run with the label set it had | 10, and 2 INFO | 3: `@gwnshop/zapo@1.1.0`, `z123-gate@1.0.4`, `supunfernando-baileys@0.0.18` | 0 seen |

- **Cost: about 0.3 new review items a day** (3 releases in 9.9 days, two of them found by two
  rules), all in packages OSV names. Under decision 0031 the two WhatsApp ones count as benign.
- The two INFO notes are `@expofp/floorplan@3.74.1` and `plasmite@2.0.4`, both from CI, in which
  nobody has seen anything malicious. The other seven of the ten were reported live already; I
  didn't read those again.
- **The zeros of the redirect rule say little.** Only 154 files in the 76,409 tarballs have both a
  request and a navigation. The rule was narrowed once on a benign match (above); the 22,000
  updates it came from were then read again from the start, and the rest of them are unseen data.
- The hunt's list for the third rule had 10 releases, partly with hindsight. With the labels each
  run really had, `@disjukr/execute` 0.2.8 and 0.2.12 don't appear, as the skeptic said.
- Time: the channel rule about 1 ms a tarball, the redirect rule 5 ms in all, 0.6 s at most.
  Crafted scripts cost the redirect rule at most 0.6 s for 64 KiB (it reads 200 levels of nesting;
  the deepest of 1,172 ordinary scripts has 75). The first build's claim for the channel rule was
  wrong (99 s for an 18 KB file); [below](#after-the-reviews-2026-12-29) has the new bound.

End to end (`funnel replay`, offline, nothing recorded): `@gwnshop/zapo@1.1.0` is
reported with score 7 and `z123-gate@1.0.4` with score 6, each through two of these rules, and
both pass the funnel's gates. `@rijalganzzisbackk/newsletter@1.0.3` (score 1) and
`buy-relay-widget@1.0.0` (score 0) are not reported.

## Consequences

- `static.html-redirector` and the channel rule have new versions, so Stage 2's fingerprint moves.
  Stage 1's intel has a new rule and `triage.json` a new block, `known_previous`. A re-score of an
  old run gets the new finding too, from the labels of its own `as_of`.
- The evaluation harnesses take one version at a time, so the limit of five doesn't apply there.
- Not seen by the channel rule: ids in another file, fetched or joined from parts, a computed method
  name, a helper started from another file or straight from the client's own start method (the user
  calls that), `timers/promises`, an event that isn't about connecting (`messages.upsert`), and
  names of one or two letters outside the window (minified code).
- Not seen by the redirect rule: a script over 64 KiB or nested past 200 levels, a package with
  more than 8 files, a minified script that also exports something, a request in one file and the
  navigation in another, WebSocket, EventSource, `import()` and JSONP answers, a value that goes
  through storage, a client object (`axios.create`), a hidden host (other than in base64, a constant
  or a `+`), a computed property (`window["loc" + "ation"]`), a link the script fills in and then
  clicks, an `<iframe>`, a click handler on the whole page that mentions `event.target`, and a path
  the answer completes to another site (`"/" + "/host"`).
- Still reported and possibly benign: a page that asks its own API, on another host, whether the
  visitor is signed in and goes to the sign-in address in the answer. The two can't be told apart
  from the code.
- Not seen by the third rule: a second release after the named one, once an unnamed one lies
  between them.
- **Not measured:** the days after a mass compromise. None fell in the ledgers. OSV published
  910 records with version lists on 2026-08-05 alone. The limit bounds what follows such a day to
  5 reports a run, which can still be many in a day of hourly runs.

## After the reviews (2026-12-29)

Each finding was reproduced, then fixed with a test:

| Finding | Fix |
|---|---|
| Channel: 99 s for an 18 KB file nested 4,000 deep, 91 s for 12 MB with 700 function names | `lang/listeners.py` reads the file once (triggers, named functions, uses) and follows from the triggers: linear, whatever the nesting, names or number of follows. The same files now take 0.02 s and 2.7 s; the worst we could write, 3 s and 340 MB |
| Channel: no limit for a package | 2 MiB of files are followed for one package; past that, or with over 150,000 calls, or nested too deep to read, a connect listener or timer anywhere in the file is enough (the skeptic's test), and the finding says so. Padding hides nothing |
| Channel: `connect`, `authenticated`, an event in a constant, `setImmediate`, `CH.map(...)`, an id in a property or an element avoided it | all count |
| Channel: an unrelated timer less than 1,200 characters before a method the user calls was enough | not when that method is a named function nothing starts |
| Redirect: a docs page going to `"/" + latest + "/"`, a `"#" + id`, or its own address with a new `?v=` | an address that starts on the page's own site is not followed |
| Redirect: `await open(\`https://host/activate?code=${...}\`)`, a command-line login (`zdravo-cli`, met in the sample below while `window.open` was being added) | an address that names its site is not followed either, and `open` counts only where the file doesn't bind that name |
| Redirect: click handlers set through a helper, a constant or an event map, and a payment button's `onApprove` | read as the visitor's |
| Redirect: an alias of `location` or `fetch`, `window.open(u)`, a `<meta>` refresh, a host in a variable, the first click anywhere on the page | all count |
| Redirect: an `onload` value with a `<script>` in it moved the evidence to other lines | such a value is left out; places stay the page's |
| Previous: provenance on the next release alone made it INFO, and any account can have it | the named release must have come from CI too |

For the third rule this departs a little from the skeptic, who exempted any CI release. The two empty
CI releases it saw (`@expofp/floorplan@3.74.1`, `plasmite@2.0.4`) may now count: their predecessors'
metadata is no longer stored, so the cost is **0.3 to 0.5** review items a day instead of 0.3.

**Measured again** with the corrected rules, every fire read
(`/srv/kitsunox/scratch-step4/huntfix/fix/`):

| Rule | Tarballs | Fires | New | Benign |
|---|---|---|---|---|
| channel v3 | the 3,217 stored releases of WhatsApp-type packages | 22 | the same 22 releases, at the same lines | as before |
| channel v3 | 14,325 packages drawn at random, none in the samples above | 0 | 0 | 0 |
| redirect v8 (its new shape) | the same 14,325, of them 6,779 small packages; 860 of their files hold a request and a word for the page | 0 | 0 | 0 |

The redirect shape also matched in one package too large for the rule (`@modulus-learning/agent`, a
sign-in client that goes to the server its caller names), which stays unreported. `z123-gate@1.0.4` is
still reported, `buy-relay-widget` and `@tap-payments/connect-v2` still aren't. The third rule was not
replayed: its change can only turn INFO into MEDIUM, for the two releases named above.

## Correction: provenance (2026-12-29, decision [0052](0052-going-back-and-held-out-review.md))

- **The table counted a rule that wasn't the code's.** `prev.py` knew only trusted publishing, not
  provenance. With v1's exemption for provenance, `supunfernando-baileys@0.0.18` was a note, not one
  of the 3 new reports: 0.0.17 and 0.0.18 were both published by one person, with provenance.
- **v2 exempts trusted publishing only**, on both releases, which is what the table counted: 10 fires,
  3 new, about 0.3 review items a day.
- **The two empty CI releases stay notes.** npm still has the metadata of the releases before them:
  both came by trusted publishing, so the "0.3 to 0.5" above is 0.3.
