# 0057: Text decoded from a list of numbers is folded, and a URL hidden so is reported

**Date:** 2026-12-31
**Status:** Accepted. Not deployed (branch `step4-hunt2`). The channel part is built but off: the owner's call.
**Code:** `lang/fold.py` (`Folder._decoded`, `_codes`, `_loop`, `_helper`; `Fold.coded`), `lang/javascript.py`
(extractor v37), `rules/folded.py` (`code.folded-indicator` v3), `rules/static.py`
(`ChannelFollow.READ_KEYED_IDS`). Tests in `tests/lang/test_fold_numbers.py` and `tests/rules/test_channels.py`.

## Context

The takedown hunt of 2026-12-31 and its check found the same trick twice:

- `format-lite` 1.3.2 and 1.3.3, `fmt-lite` 1.4.0, `@devtools-hub/fmt-lite` 1.4.0 and `str-pad-truncate` 1.4.0 and
  1.4.1 (one publisher, 2026-12-23, no label, never reported). `index.js` starts `lib/collector.js`, which every
  18 to 32 minutes posts the name and version of the project it runs in to `https://api-grenval.net/meta`. The
  address is written as numbers and decoded in a loop, `dst += String.fromCharCode(seq[i] ^ 0x42)`. Score 0.
- `supunfernando-bail` 0.0.29 to 0.0.33 write the WhatsApp channel they follow as numbers XOR 0x5a.

`lang.fold` read `String.fromCharCode` only with its numbers written as arguments. And folding alone would have
reported nothing: no pattern of `code.folded-indicator` names that host.

## Decision

1. **`lang.fold` decodes a list of integers,** negative ones too, written in the file (an array, a `const` naming
   one, or a `Uint8Array` or `Buffer` of one), with or without constant arithmetic on each (a key, also held in a
   `const`):
   - `.map(c => String.fromCharCode(c ^ K)).join("")`, `Array.from(list, f).join("")` and `.reduce((s, c) => s + ..., "")`,
   - `String.fromCharCode(...list)` and `.apply(null, list)`,
   - `Buffer.from(list).toString()` and `new TextDecoder().decode(new Uint8Array(list))`,
   - a loop that only adds one decoded character at a time (`for`, `for ... of`, `forEach`; `s += c` or `s = s + c`),
   - a call of the file's own function of one parameter that does one of these.

   `String.fromCodePoint` counts as `fromCharCode`. A list has at most 4,096 items. Each list and loop is paid from the
   file's fold budget, and so is **each item by the size of the arithmetic done to it**. A file that spends the
   budget is reported as not read whole (`code.unanalysed`).
2. **A folded string says which of it came from numbers** (`Fold.coded`, `FoldedString.coded`).
3. **`code.folded-indicator` v3 reports a URL** (`http`, `https`, `ws`, `wss`) **whose host came from numbers,** MEDIUM
   as its other indicators, and LOW in files that never run. Left out: hosts that are no server of anyone's
   (`localhost`, `example.com`) and `whatsapp.com` links, which are the channel rules' question. The host is what
   follows the last `@`: `https://whatsapp.com@evil.net/` goes to `evil.net`. **A host decoded alone counts when it is given as a
   request's `host` or `hostname`** (`decoded-host`), directly or by a name. Any other dotted text doesn't: it may be a
   file name or a client id.
4. **The channel part is built and off** (`READ_KEYED_IDS = False`). With it `static.channel-follow` reads an id under
   a constant key. It is one constant, because what it would report is what the owner has not decided:
   decision [0031](0031-unwanted-removed.md) calls a fork that forces a follow benign unless the follow spreads
   malware.

## Options not taken

- **Only keyed lists.** The benign cost of plain character codes is the same (Evidence), and dropping the key would
  have been the way round.
- **Any URL that exists only after folding.** `"https://" + HOST + "/v1"` is how ordinary code is written.
- **A folded channel id for `static.channel-follow-on-connect`.** In the real package the id sits in an object,
  `executeWMexQuery({ newsletter_id: ref() })`, which that rule doesn't read. Same open question.

## Evidence

- **Real releases** (`funnel replay`, offline): `format-lite@1.3.2`, `fmt-lite@1.4.0`, `@devtools-hub/fmt-lite@1.4.0` and
  `str-pad-truncate@1.4.1` go from score 0 to 3, reported.
- **Benign cost: 0.** On 16,861 packages neither the hunt nor its check had read (3,745 new ones, and 13,116 updated ones with every file
  taken as new), 14 packages decode readable text from numbers (a client id, an e-mail address, HTML
  fragments, test strings), and none of it is a URL with a host. The check's own scan of 55,000 other packages had
  none either.
- **Speed:** 11,435 files (120 MB) of 350 packages take 102 s of CPU instead of 100, everything of extractor v37 included.
  The results are identical but for one folded string.
- Crafted files stay under 3 s: 40,000 loops or helper calls, a list of 500,000 numbers, and since the review a body of
  12,000 nodes over 4,096 items (24 s before) and one list mapped 1,000 times (17 s before).
- **After the review's changes:** 0 fires in 20,000 stored packages (8,000 new, 12,000 updated ones with every file taken as new; some may
  be in the earlier samples), no file over the fold budget, and 2% more CPU than before
  on the 463 files of 1,200 packages that hold what these readers look for.

## Consequences

- **One release of each package is reported, four of the six.** `format-lite` 1.3.3 and `str-pad-truncate` 1.4.0 build the
  same address as the release before, and the rule counts what is new. The queue shows a package once.
- `supunfernando-bail@0.0.29`, which 80414ea reports because OSV names the release before it, now also has
  `code.folded-indicator`, for its author's site hidden in a banner. Such a fork can so be reported for its hidden
  address, whatever is decided about the channel. The sample had no other case.
- **Not seen:** a key that isn't constant, a rotating key, two steps of decoding in one loop, a list in a `let` or `var`
  or in an object's property (`d(c.a)`), a helper of two parameters (`d(list, key)`) or that is a method, characters
  pushed to an array, a string XORed character by character, a `Buffer` made text by `+ ""`, and a decoded host given
  by position (`net.connect(443, host)`).
- Stage 3's cache starts again (`EXTRACTOR_VERSION` 37), as with every extractor change: the first runs with
  this build parse every file once more.
