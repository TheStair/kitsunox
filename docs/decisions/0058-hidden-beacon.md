# 0058: Identity through `new URL`, and a program that restarts itself out of sight

**Date:** 2026-12-31
**Status:** Accepted. Not deployed (branch `step4-hunt2`).
**Code:** `lang/taint.py` (`URL_CARRIED`), `lang/beacon.py`, `rules/beacon.py` (`code.hidden-beacon` v1), extractor v37.
Tests in `tests/rules/test_beacon.py`.

## Context

`agentpost-cache-check` and `agentpost-review-cache` 0.0.1 (removed by npm, then labelled MAL-2026-22471 and -22473) hold one identical
`bin` program. It prints `INDEX-CACHE-OK`, starts itself again detached with its output ignored, and exits. The copy
waits 3.5 seconds and sends the host name and user name to `mcp.isakov.fyi`. Nothing runs at install or load, so
the rules that read identity (`npm.load-fingerprint`, `code.load-exfil`) don't look at it. And Stage 3 lost the value
anyway: `lang.taint` follows it through known conversions only, and `new URL(base + "?" + qs)` was not one.

## Decision

1. **`new URL(x)` carries the machine's identity** (host name, user info, network interfaces) in `exfils`, and so does the
   URL a parameter is set on (`url.searchParams.set("h", x)`, `append`). `code.load-exfil` reads the same flows, so it
   is now version 7. Not secrets, credential files or the home directory: the first measurement had 7 new
   load-time flows in 12,207 packages for every kind, all in ordinary tools.
2. **`code.hidden-beacon`, MEDIUM, weight 3,** reports a file that does all three:
   - starts **itself** again (`__filename`, `import.meta.url`, `process.argv[1]`, `process.argv.slice(1)`, also through
     names) with `detached: true` (or `1`, or `{ detached }` of a name that is true) and `stdio: "ignore"`,
   - sends **both the host name and the user name** in one request,
   - to a **fixed outside host,** also as the default of a setting (`process.env.X || "https://..."`).

   Any file counts, a `bin` program too, except documentation, tests and examples. On an update, only a request
   the release before didn't make.

## Options not taken

- **Host name or user name.** The first design. In 55,000 packages it also fits 14 ordinary command-line tools, which
  name the device when they log in or pair (`@getpier/cli`, `getyeppo`, `roomier`, `gumballs`, `@codetunnel/cli`, ...).
- **Leaving the start out.** Tools that send both names openly exist, and `npm.load-fingerprint` covers it at load.

## Evidence

- **Real releases** (`funnel replay`, offline): both packages go from 2 (not reported) to 5, reported.
- **Benign cost: 0** on 16,861 packages neither the hunt nor its check had read (3,745 new ones, and 13,116 updated ones with every file
  taken as new): no hidden beacon, and no new identity flow through `new URL`. The check's scan of
  55,000 other packages, with a rougher form of the rule, found only the two packages themselves.
- **After the review's changes:** no hidden beacon in 20,000 stored packages but `agentpost-cache-check` itself, and
  `code.load-exfil` v7 fires on the same six packages as with the code before the review.

## Consequences

- **Thin evidence:** the two packages are one file. The rule describes a behaviour, not that file, but nothing else
  has shown it yet.
- **Easy ways round:** the worker in a second file, one name only, the two names in two requests, `process.env.USER`
  alone, the names read with a shell command, the file named by a written path (`require.resolve("./index.js")`: the
  extractor doesn't know a file's own name), output that is piped and never read (`stdio: "pipe"`, or `null` in the
  list) instead of ignored.
- The cost on other files is three searches for a word (`detached`, `hostname`, `userInfo`).
