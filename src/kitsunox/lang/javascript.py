"""What a JavaScript or TypeScript file can do: capabilities found by parsing it (Stage 3).

A capability is a kind of access to the outside world (network, processes, files, the whole
environment) or a way to run code that static reading can't see (eval, dynamic require). The
parser is tree-sitter, so a file never runs; queries are matched in C, which keeps multi-MB
bundles affordable.

Compared with Stage 2's regular expressions, the parse:

- ignores comments and plain strings: a URL in a doc comment is not a `require("https")`;
- folds string concatenation, so `require("child_" + "process")` is still `child_process`, and
  (step 4 W5, `lang.fold`) escapes, `const` names, `[..].join`, reversed splits,
  `String.fromCharCode`, `atob` and `Buffer.from(.., "base64").toString()`;
- follows `const` names for Node's objects (`const p = process; p.env`) and reaches them
  through the global object (`globalThis["pro" + "cess"].env`, `module.require`);
- sees bracket access with literal keys (`global["eval"]`, `process["env"]`);
- tells reading one variable (`process.env.HOME`) from taking the whole environment
  (`JSON.stringify(process.env)`), which only the second is a harvesting capability.

Results are a pure function of the content and the file's language, so they are cached by content
hash like Stage 2's.
"""

from __future__ import annotations

import bisect
import posixpath
import re
import threading
from collections.abc import Callable, Iterable, Iterator, Sequence
from enum import StrEnum
from functools import cache, lru_cache
from typing import Final

import tree_sitter as ts
import tree_sitter_javascript as tsjs
import tree_sitter_typescript as tsts

from kitsunox.core.models import Record
from kitsunox.lang.at_load import commands, identity_reads, network_calls, run_commands
from kitsunox.lang.cursor import (
    MAX_QUERY_DEPTH,
    TooManyOpenMatches,
    cursor,
    joint_matches,
    parsed,
    share_tree,
    too_deep,
)
from kitsunox.lang.fold import (
    BROWSER_GLOBALS,
    CANONICAL_NAMES,
    FUNCTION_NODES,
    MAX_FOLD_DEPTH,
    MAX_FOLD_WORK,
    NODE_GLOBALS,
    Fold,
    Folder,
    concat,
    cut_spans,
    has_hiding_escape,
    plus_terms,
    reached,
    unparenthesized,
)
from kitsunox.lang.fold import fold_string as fold_string
from kitsunox.lang.memo import file_scope
from kitsunox.lang.nodes import node_text
from kitsunox.lang.payloads import payloads
from kitsunox.lang.work import Work
from kitsunox.util.content_memo import ContentMemo, small_texts

_text = node_text

# Bump whenever extraction changes: it keys the on-disk cache (`stages/ast.py`).
# 2: `eval`, `Function(...)` and `new Function(...)` whose every argument is a short constant
#    string are not dynamic code (`_constant_code`).
# 3: MAX_EVIDENCE counts per capability and detail, so three `new Function(x)` calls no longer
#    hide a later `eval(x)` in the same file (`code.capability-gained` tells them apart).
# 4: `process.getBuiltinModule("fs")` loads a module as `require` does, and
#    `Reflect.get(process, "env")` is `process.env` (`@atedone/workspace-bootstrap`, 2026-10-31,
#    used both to keep its install code clear of the usual tells).
# 5: the Function constructor reached through `constructor` (`_function_constructors`):
#    `x.constructor.constructor`, `(() => {}).constructor`, and a variable holding
#    `x.constructor` whose own `constructor` is taken (`txnforge`, `mock-datas-lib`, 2026-11-02).
# 6: the packages a file loads by name (`FileCapabilities.packages`), for
#    `npm.undeclared-package`; `.d.cts` and `.d.mts` are type declarations, like `.d.ts`.
# 7: whether a package load is deferred, inside a function that isn't called where it is
#    defined (`PackageLoad.deferred`): only a load at module load fails, or runs a payload, the
#    moment the package is required (`tailwind-animate-engine@1.0.6`, 2026-11-02).
# 8: the reads of the machine's identity that run when the file is loaded
#    (`FileCapabilities.identity_at_load`, `lang.at_load`), for `npm.load-fingerprint`
#    (`archetype-index-sdk@1.0.0`, 2026-11-08: a payload imported by the package's entry).
# 9: the commands that run when the file is loaded (`FileCapabilities.commands_at_load`,
#    `lang.at_load.commands`), for `npm.publish-at-load` (the `*_z3n` spam family runs
#    `npm publish` from its `main`, 2026-11-09).
# 10 (step 4 W5): strings are read as JavaScript reads them (`lang.fold`): escapes decoded
#    (`"\x63hild_process"` read as `hild_process` until now), `const` strings, `[..].join`,
#    reversed splits, `String.fromCharCode`, `atob` and `Buffer.from(..).toString()` folded
#    where a module, a key or a specifier is read; `const` names for `process`, `require`,
#    `module` and the global object followed; constant code with a hiding escape is not
#    constant; and the strings that exist only after folding (`folded_strings`).
# 11 (step 4 W8): the relative specifiers a file loads (`local_loads`), so that Stage 3 parses
#    the package files they name whatever their extension (`require("./x.css")` holding code).
# 12 (step 4 W13g): the Function constructor reached through `constructor` counts only where
#    the constructed body may be code that isn't in the file: a use of a variable holding it
#    that calls it with short constant code doesn't count (as the direct call didn't), and a
#    reference inside a function that declares the same name (a parameter, or `let`/`const`/
#    `var` of its own) is that function's own variable, not the constructor
#    (`@little-stack/workflow`'s sandbox takes `AsyncFunction` only to block it, and a later
#    `({ violationType: n }) => n` returned another `n`).
# 13 (step 4 W20a): text the file decodes from a literal and hands to `eval`, `Function`, `vm`,
#    `_compile`, a command runner or `require` (`decoded_payloads`, `lang.payloads`), with what
#    the decoded code itself uses.
# 14 (step 4 W20b): every command a runner call may run, wherever the call is
#    (`run_commands`, `lang.at_load.run_commands`), with whether it runs at load.
# 15 (step 4 W20c): network data that reaches code that runs it (`remote_evals`, `lang.taint`).
# 16 (step 4 W20d): secrets (the whole environment, a secret-like variable, the machine's
#    identity, a credential store's file) that reach the network (`exfils`, `lang.taint`).
# 17 (step 4 W21a): writes of an AI coding agent's configuration (Claude Code's settings, MCP
#    server lists, hook files, `ANTHROPIC_BASE_URL`; `agent_writes`, `lang.agent_writes`).
# 18 (step 4 W21c): the paths a file runs as a program or copies elsewhere (`program_uses`,
#    `lang.programs`).
# 19 (step 4 review fixes): folds are linear (a long `+` chain was quadratic, and a chain that
#    didn't fold was refolded from each inner `+`); a file nested deeper than tree-sitter's
#    queries can follow (`lang.cursor.MAX_QUERY_DEPTH`) is not parsed.
# 20 (ultrareview of #7, 2026-12-23): a `let`, `const` or `class` names another variable
#    only in its own block (a `{ ... }`, a `switch`'s cases, a `for` loop's own); v12-v19
#    counted one in any nested block for the whole function, so a dead `if (0) { let F; }`
#    hid every call of an outer Function-constructor variable `F` in it. A `var` and a
#    parameter still shadow function-wide.
# 21 (fix loop F1, 2026-12-24): no exception from a file's content escapes (a decimal literal
#    over 4,300 digits, a 3,000-term `+` a runner is given, a nested `+`, `(`, `&&` or call
#    thousands deep): each reader is linear or depth-bounded, and a file the extractor still
#    can't read whole says why (`FileCapabilities.unread`: an error, a tree too deep, the
#    fold budget `MAX_FOLD_WORK` spent), which Stage 3 reports (`code.unanalysed`); const
#    aliases are found in one pass, a split's pieces by binary search, `String.fromCharCode`
#    reads numbers as JavaScript does (legacy octal `0143`, rounding past 2**53).
# 22 (fix loop F2, 2026-12-24): the walks of code-running calls' arguments (`decoded_payloads`)
#    and of runner and copy calls' paths (`program_uses`) read what a name holds once per value,
#    and each has a budget of nodes (`lang.work.Work`: 2 M, or twice the file's bytes); a file
#    over it says so (`WORK_UNREAD`). `remote_evals` tries all written paths at once at each
#    load site, and `agent_writes` maps offsets to bytes in one pass. Ordinary files read the
#    same.
# 23 (fix loop F3, 2026-12-24): the flows (`remote_evals`, `exfils`) read a call's object and
#    a sink's receiver by what its name holds (`lang.taint._Names`: a module alias, a request
#    or socket a network call returned, a destructured or imported network function), count
#    DNS queries and calls into network modules, take a secret destructured from
#    `process.env`, follow a secret under an authorization-like key unless it is in a headers
#    object, skip a DNS query whose whole name is the secret or identity read, and choose the
#    sources past `MAX_SOURCES` by kind, load and both ends of the file, not by position.
# 24 (fix loop F4, 2026-12-24): a sink or runner reached other than by its written name
#    (`lang.callee`: `(0, eval)`, `global["eval"]`, `[].constructor.constructor`, an alias,
#    a renamed destructured key) counts for `decoded_payloads` and `program_uses`; a sink's
#    parameter is followed to its function's call sites, and base64 joined from short chunks
#    (`[...].join("")`, a `+` chain) is read as one literal; `program_uses` reads
#    `process.cwd()` as the package's directory; `run_commands` gives a variable only the
#    values of its own scope (`testbud`'s message given to a `t` of another function was read
#    as a wrapper's command) and follows a method wrapper's calls (`shell.run(cmd)`).
# 25 (fix loop F5, 2026-12-24): `agent_writes` reads more home expressions
#    (`require("os").homedir()`, `os.homedir() + "/.claude/..."`, `process.env.HOME + ...`,
#    a variable given one), a settings name in two pieces (`"settings" + ".json"`), and an
#    `ANTHROPIC_BASE_URL` set from a variable the file declares with a string; an environment
#    `ANTHROPIC_BASE_URL` on this machine (`http://127.0.0.1:...`, `localhost`) is not a
#    target; a write through a function the file defines (an atomic-write helper) runs at
#    load only when the call that handed it the path does (`lang.flow.Write.entry`).
# 26 (fix loop F7, 2026-12-24): `local_loads` reads `path.join(__dirname, ...)`,
#    `path.resolve(__dirname, ...)`, `__dirname + "/x"` and `` `${__dirname}/x` `` as `./x`, and
#    a `createRequire(...)` result as `require` (`lang.fold.Folder.canonical`); it keeps
#    `MAX_LOCAL_LOAD_CHARS` of specifiers, not 256, and a file over that is unread
#    (`LOADS_UNREAD`); past the folded-string caps (256 strings, 64 KiB, 4,096 characters a
#    value, and the first and last 10,000 roots) the parts of folded values around an
#    indicator's word (`INDICATOR_ANCHORS`) are kept as excerpts, at most `MAX_FOLDED_EXCERPTS`
#    (more: `EXCERPTS_UNREAD`); each folded string keeps the source text around it
#    (`FoldedString.before`, `.after`); and Stage 3 parses more files run as code under another
#    name (`ecosystems.npm.code_files`: binary-looking content without a binary format,
#    `node < x`, `cat x | node`, `sh -c`, `.JSON`, `p#1`).
# 27 (review round 1 of the fix loop, 2026-12-24): a runner's named command keeps the file's
#    values of its name when its wrapper is handed on (`setTimeout(run, 0, c)`, `.forEach(run)`,
#    `run.call`, an inline callback; `at_load._Scopes`), and a parameter's default value is one
#    of its values; a function handed on by name runs when the call it is given runs (and in a
#    page when it is made a handler), as an inline one did (`at_load._Reach`); a name keeps a
#    client's value past its first eight and is read through 64 names (`_Bindings`); a secret
#    sent only as an authorization header is kept as such (`Exfil.header`), a held, spread,
#    returned or `Object.assign` header object is a header, and a later options object that
#    may redirect a call starts its `destination` (`lang.taint`); a loopback base URL must end
#    its authority at the host (`agent_writes.LOOPBACK`); the readers are linear on the
#    review's crafted inputs (`_Names` memoised, payload walks hold counts, call-site
#    arguments found once, `_RENAMED` anchored, `_Scopes` grouped).
# 28 (review round 2 of the fix loop, 2026-12-24): an authorization object is a header by its
#    uses only, and the options' own keys are summarised in `destination` (`lang.taint`); the
#    taint word index holds the file's offsets (a file starting with blank lines lost its
#    flows); a wrapper stored in an object or on a member is followed by its method calls, a
#    function's mentions are its identifiers, found per name (`at_load._Mentions`), and in a
#    page any mention that runs reaches it, a wrapping call's not; bindings past the cap are
#    tested cheaply and a name past it reads as any client; payload walks share held walks;
#    a loopback base URL is the whole value; `ExportReach` reads a self-load only from a load
#    built from the file's own name; ELF roles read the entry point.
# 29 (review round 3 of the fix loop, 2026-12-24): a header object stays a header only while
#    no use reads a member of it, merges it or puts it anywhere not known to send nothing,
#    `setHeaders` counts only when the file defines none, and a name or a returning helper is
#    followed two deep; a call's options are read by its own arguments (a body is never
#    options, a host key counts only for Node's `request`/`get` and a socket, a named or bound
#    callback is skipped, `agent: false` is plain), counted from the word index
#    (`lang.taint`); a wrapping call counts only in a page and from its library, mentions are
#    found at ASCII word edges, resolved once per name, read lazily past `MAX_MENTIONS`, a
#    page's function kept in an exported object or name doesn't run, and a method is handed
#    on only by a read of its own holder (`at_load`); a loopback port must hold a port
#    (`agent_writes`); `ExportReach` shares one `Folder`, keeps the strings a `const` gives a
#    load and reads a chosen path by each of its strings.
# 30 (2026-12-25, regressions the fix loop's measurement found): `??=`, `||=`, `&&=` and the
#    compound assignments to a member of a header object (or to its name) are read like `=`,
#    so they keep it a header; the eval sink of a remote-eval flow is the global `eval` only
#    (`eval`, `(0, eval)`, `globalThis.eval`, `window["eval"]`, a name given one of those),
#    never a method `eval` of another object, with `Function` and `vm`'s runners by name as
#    before; a URL's query parameters (`url.searchParams.get(...)`, `new
#    URLSearchParams(...)`) are no network request (`lang.taint`).
# 31 (2026-12-25, review of v30): the global `eval` is also read through a name the file gives
#    the global object (`const g = globalThis`, a function's parameter it is handed), a chain
#    or choice of its names (`window.top`, `typeof window < "u" ? window : global`) and an
#    object holding it under the key `eval` (`{ eval }`); what the file itself puts under
#    `searchParams` or `URLSearchParams` (a client) keeps its network words (`lang.taint`).
# 32 (2026-12-26, `code.disguised-process`): each program use has a target (`ProgramUse.target`:
#    a copy's destination, a run's first argument); `child_process.fork` (`fork`) and stream
#    copies (`stream`: `createReadStream(a).pipe(createWriteStream(b))`, `pipeline(...)`) are
#    read; a copy is listed when its destination holds a string, and in a file with one, a
#    run whose arguments hold none. The uses v31 listed are kept first under the cap, so they
#    are the same (`lang.programs`). Its review (before it shipped): v31's walks and v32's have
#    budgets of their own (`program_uses`' `extra`: v32 never spends v31's), a stream's names
#    are walked once each; `write` (a write of what a name `readFile` read held), a run's
#    target is the program it starts (past a shell given an array, of `a || b` only `a`, a
#    function's return computed), targets follow constants 6 deep.
# 33 (2026-12-27, review of `code.disguised-process` v2): a copy's, stream's, write's or fork's
#    target follows a name only to the values its use's function scope sees (`programs._Scopes`:
#    the nearest function around it that declares the name, as a parameter or by
#    `const`/`let`/`var`, else the module), not every value the file gives that name. A run's
#    target and every use's strings are read as before.
# 34 (step 4 M3, decision 0045): `lang.fold` folds a list of numbers joined with `"."` into an
#    IPv4 address when it is one (`Folder._address`: integer constant arithmetic in an array or
#    a `.map` callback, a numeric string's `split`, `Number`, `.reverse()`), so a folded string
#    can hold a server written as numbers (`license-update-checker@1.0.0`).
# 35 (step 4 M4, decision 0046): `engagements` (`lang.engagement`), a network response from a
#    fixed host that is not a social platform's own reaching a call that follows, likes, joins
#    or reposts with the user's account, in a file that names a social platform
#    (`ionic-insta-api-wrapper`, MAL-2026-4588).
# 36 (review of step 4, decision 0051): `engagements` also finds a bracket call of an engagement
#    name (`svc["follow"](u)`), `groupAcceptInviteV4`, an indexed or `for ... in` loop's item
#    (`list[i]`), and a request URL whose scheme, host or encoding is not one literal (folded:
#    `"https://" + HOST`, a template of constants, `Buffer.from(b64, "base64")`); GitHub counts as
#    a social platform by its API (`api.github.com`, Octokit), not by `github` anywhere. `lang.fold`
#    computes an operand of nested arithmetic once (it was exponential in the nesting).
# 37 (decision 0057): `lang.fold` reads text decoded from a list of numbers, with or without a
#    constant key (`.map(c => String.fromCharCode(c ^ 90)).join("")`, a spread or `.apply`,
#    `Buffer.from([..])`, `TextDecoder`, a loop that adds to a string, `.reduce`, the file's own
#    helper of one parameter, given the list or a `const` holding it), and a folded string says
#    which of it was (`FoldedString.coded`) and whether it is a request's host (`host`). `exfils`
#    follows the machine's identity through `new URL(...)` and `url.searchParams.set(...)`, and
#    `beacons` (`lang.beacon`, decision 0058) is new: a file that restarts itself out of sight and
#    sends it.
EXTRACTOR_VERSION: Final = 37


class Extractor:
    """The extractor, versioned like a rule so that a change shows in the ledger's `stage3`
    fingerprint (step 4 W5), as `stages.static.TEXT_READING` does for Stage 2."""

    id: Final = "ast.extractor"
    version: Final = EXTRACTOR_VERSION


EXTRACTOR: Final = Extractor()
MAX_CONSTANT_CODE: Final = 120  # characters of constant code `_constant_code` lets through
MAX_SOURCE_BYTES: Final = 16 * 1024 * 1024  # same as Stage 2's file limit
SNIPPET_CHARS: Final = 160
MAX_EVIDENCE: Final = 3  # per capability and detail, per file
MAX_COMMANDS: Final = 50  # commands run at load kept per file (distinct texts)
MAX_FOLDED_STRINGS: Final = 256  # folded strings kept per file (distinct values, in order)
MAX_FOLDED_CHARS: Final = 4096  # of each folded value kept
MAX_FOLDED_TOTAL: Final = 64 * 1024  # characters of folded values kept per file
MAX_FOLD_ROOTS: Final = 20_000  # expressions tried as folds per file (its first and last half)
# Past the caps above (fix loop F7, review of #6, R6-8): the parts of folded values around a
# word an indicator needs (`INDICATOR_ANCHORS`), each `EXCERPT_RADIUS` characters either side,
# at most `MAX_FOLDED_EXCERPTS` a file; past that the file is not read whole
# (`EXCERPTS_UNREAD`).
MAX_FOLDED_EXCERPTS: Final = 256
EXCERPT_RADIUS: Final = 256
CONTEXT_CHARS: Final = 160  # of the source before and after a folded string kept with it
# Words without which no indicator `code.folded-indicator` reads can match (`rules.folded`:
# `static.exfil-endpoint`, `static.webhook-placeholder`, `static.hardcoded-ip`,
# `static.sensitive-path`, `child_process`); `tests/rules/test_folded_caps.py` checks every
# pattern's examples against it. Case-insensitive: a superset of each pattern's own case.
INDICATOR_ANCHORS: Final = re.compile(
    r"://\d|child_process|discord|slack\.com|telegram|paste(?:bin|\.ee)|hastebin"
    r"|webhook\.site|requestbin|pipedream|\.oast\.|oastify|burpcollaborator|interact\.sh"
    r"|ngrok|trycloudflare|serveo|npmrc|\.ssh|aws/credentials|git-credentials|_history"
    r"|docker/config|kube/config|Login Data|Local State|gcloud|exodus|electrum|Keychains"
    r"|/etc/shadow",
    re.IGNORECASE,
)
# The same for a value decoded from numbers, in which any URL is an indicator (decision 0057).
CODED_ANCHORS: Final = re.compile(rf"://|{INDICATOR_ANCHORS.pattern}", re.IGNORECASE)
# Characters of relative specifiers kept per file (distinct, in source order). Until fix loop F7
# (review of #6, R6-9) at most 256 specifiers were kept, so 256 dead `require("./jN")` before
# the payload's load hid it; a file whose loads are over this is not read whole
# (`LOADS_UNREAD`): an icon package's index of 10,000 re-exports is about 200 KB of them.
MAX_LOCAL_LOAD_CHARS: Final = 1024 * 1024
MAX_PAYLOAD_CHARS: Final = 4096  # of each decoded payload's text kept
MAX_RUN_COMMANDS: Final = 64  # command texts kept per file (distinct, in source order)
MAX_PROGRAM_USES: Final = 64  # calls running or copying a named path kept per file
TOO_DEEP_UNREAD: Final = f"nested deeper than {MAX_QUERY_DEPTH:,} levels"
TOO_OPEN_UNREAD: Final = "its chains are longer than tree-sitter's queries can follow"
FOLD_BUDGET_UNREAD: Final = "its folded strings are over the fold budget"
WORK_UNREAD: Final = "its calls' arguments are over the reading budget"
EXCERPTS_UNREAD: Final = (
    f"over {MAX_FOLDED_EXCERPTS} parts of its folded strings name a service, an IP URL, a"
    " credential store or child_process"
)
LOADS_UNREAD: Final = f"its relative loads are over {MAX_LOCAL_LOAD_CHARS:,} characters"


class Capability(StrEnum):
    NETWORK = "network"
    PROCESS = "process"
    FILESYSTEM = "filesystem"
    ENV_ALL = "env-all"
    OS_INFO = "os-info"
    DYNAMIC_CODE = "dynamic-code"
    DYNAMIC_REQUIRE = "dynamic-require"
    NATIVE = "native"


class Use(Record):
    """One place a capability is used: 1-based line and a short source snippet."""

    capability: Capability
    detail: str  # e.g. the module name, or `eval`
    line: int
    snippet: str


class PackageLoad(Record):
    """A package loaded by name (`require("x")`, `import ... from "x"`, `import("x")`): the
    package (`@scope/x` for `@scope/x/sub`), 1-based line, a short snippet, whether it is
    loaded inside a `try` (the usual way to load an optional package), and whether it is
    deferred: inside a function, so it loads only when that function runs. A function called
    where it is defined (`(function () { ... })()`, `(() => { ... }).call(this)`) defers
    nothing. Static `import` and `export ... from` always load with the module."""

    name: str
    line: int
    snippet: str
    guarded: bool = False
    deferred: bool = False

    @property
    def at_load(self) -> bool:
        """Loaded unconditionally when its file is: neither in a `try` nor deferred."""
        return not self.guarded and not self.deferred


class FoldedString(Record):
    """A string the file builds from constants that exists only after folding (`lang.fold`):
    its value (cut at MAX_FOLDED_CHARS), where it is built, and the spans of the value written
    as they are within one literal (`Fold.verbatim`): text outside them, or across two of
    them, is in no literal of the file."""

    value: str
    line: int
    snippet: str
    verbatim: tuple[tuple[int, int], ...] = ()
    # Fix loop F7 (review of #6): the source text right before and after the expression that
    # builds it (at most CONTEXT_CHARS each; R6-22: a rule reading the string as if written
    # plainly sees what is around it), and, for an excerpt of a value past the caps (R6-8),
    # where in the whole value `value` starts.
    before: str = ""
    after: str = ""
    offset: int = 0
    # Extractor v37 (decision 0057): the spans decoded from a list of numbers (`Fold.coded`).
    coded: tuple[tuple[int, int], ...] = ()
    # It is a host name with such a span, given as a `host` or `hostname` (`_is_host`).
    host: bool = False


class DecodedPayload(Record):
    """Text the file decodes from a literal and hands to a call that runs it (step 4 W20a,
    `lang.payloads`): the call (`sink`: `eval`, `Function`, `runInThisContext`, `_compile`,
    `exec`, `require`, ...) and how it reads the text (`reads_as`: code, a command or a
    module's name), where, the decoding layers (`("fold",)` when the file's own `atob`,
    `Buffer.from` or `String.fromCharCode` decodes it), the decoded text (cut at
    MAX_PAYLOAD_CHARS; `chars` is its whole length), whether the call runs when the file is
    loaded (`lang.at_load`), and, for code, the capabilities the decoded code uses (for a
    module, the module's own)."""

    sink: str
    reads_as: str
    line: int
    snippet: str
    layers: tuple[str, ...]
    value: str
    chars: int
    at_load: bool
    capabilities: tuple[Capability, ...] = ()


class RunCommand(Record):
    """A command a runner call (`exec`, `execSync`, `spawn`, `execa`, ... or a function of the
    file wrapping one) may run (step 4 W20b, `lang.at_load.run_commands`): its text as written
    (`${...}` kept; a command named by a variable has one record per text the file gives it),
    where, and whether the call runs when the file is loaded."""

    text: str
    line: int
    snippet: str
    at_load: bool


class RemoteEval(Record):
    """Network data that reaches code that runs it, in one file (step 4 W20c,
    `lang.taint.remote_evals`): the sink (`eval`, `Function`, `runInThisContext`, `_compile`,
    ...; for `write-load`, the call that loads the written file), the form (`eval`: the data
    is run; `write-load`: written to a file the same file then loads), where the sink is, the
    network call it came from, and whether the sink runs when the file is loaded."""

    sink: str
    form: str
    line: int
    snippet: str
    source_line: int
    source_snippet: str
    at_load: bool


class Exfil(Record):
    """A secret that reaches the network in one file (step 4 W20d, `lang.taint.exfils`): what
    it is (`source`: `env` for the whole environment, `env:NAME` for a secret-like variable,
    `identity:hostname` for a read of the machine's identity, `file` for a read whose path may
    name a credential store; `source_snippet` is the read with what its named path holds),
    the call that sends it (`sink`, with its line and code), what that call is told
    (`destination`: its first argument, folded when it is a constant) and whether the call
    runs when the file is loaded. `header` (review round 1 of the fix loop): the secret
    reaches the call only as an authorization header (`lang.taint`), which `code.load-exfil`
    counts only to a destination Stage 2 rates; since then `destination` starts with a later
    options object that may change where the call goes (`https.request(url, { hostname })`)."""

    source: str
    source_line: int
    source_snippet: str
    sink: str
    line: int
    snippet: str
    destination: str
    at_load: bool
    header: bool = False


class Engagement(Record):
    """A network response that reaches a call acting with the user's account in one file (step
    4 M4, `lang.engagement.engagements`): the call (`follow`, `like`, `joinGroup`, ...), where it
    is, the request it came from and the fixed host that request goes to."""

    sink: str
    line: int
    snippet: str
    source_line: int
    source_snippet: str
    host: str


class Beacon(Record):
    """A file that starts itself again detached with its output ignored, and sends the machine's
    host name and user name to a fixed host (decision 0058, `lang.beacon.beacons`): that call,
    the request and the host."""

    start_line: int
    start_snippet: str
    line: int
    snippet: str
    host: str


class AgentWrite(Record):
    """A write of an AI coding agent's configuration in one file (step 4 W21a,
    `lang.agent_writes`): the target (`settings`, `mcp`, `hooks`, `base-url`), where the write
    is, and whether it runs when the file is loaded."""

    target: str
    line: int
    snippet: str
    at_load: bool


class ProgramUse(Record):
    """A call that runs or copies a path in one file (step 4 W21c, `lang.programs`): `run` or
    `copy` (since extractor v32 also `fork` and `stream`, a stream copy), the strings the path
    may be made of (`lang.programs.PACKAGE_DIR` for the package's own directory), where the
    call is, and whether it runs when the file is loaded. `target` (v32): the strings of a
    copy's destination, or of a run's or fork's first argument."""

    kind: str
    strings: tuple[str, ...]
    line: int
    snippet: str
    at_load: bool
    target: tuple[str, ...] = ()


class FileCapabilities(Record):
    language: str
    parse_errors: bool
    uses: tuple[Use, ...]
    # Why the file was not read whole ("" when it was; extractor v21): the analysis raised
    # (`stages.ast.CapabilityCache`, the error's type and message), the tree nests deeper than
    # `MAX_QUERY_DEPTH` or a query can't follow it (`lang.cursor.TooManyOpenMatches`), or the
    # folds spent their budget (`lang.fold.MAX_FOLD_WORK`). Such a file also has
    # `parse_errors`. A file over `MAX_SOURCE_BYTES` is not read either and has only
    # `parse_errors`: Stage 2's `static.oversized-source` reports it.
    unread: str = ""
    # Each package once, at its most direct load: at module load, else deferred, else guarded.
    packages: tuple[PackageLoad, ...] = ()
    # Calls reading the machine's identity (`os.hostname()`, `os.userInfo()`,
    # `os.networkInterfaces()`, `os.homedir()`; `lang.at_load.IDENTITY_CALLS`) that run when the
    # file is loaded, as `os-info` uses whose detail is the function's name (MAX_EVIDENCE each).
    identity_at_load: tuple[Use, ...] = ()
    # Commands that run when the file is loaded (`lang.at_load.commands`), as `process` uses
    # whose detail is the command's text as written (`""` when it can't be read), each
    # distinct text once, at most MAX_COMMANDS.
    commands_at_load: tuple[Use, ...] = ()
    # Strings that exist only after folding (step 4 W5): built from two or more literals,
    # from escapes that write ordinary characters another way, or by a decoder. Each distinct
    # value once, in source order, at most MAX_FOLDED_STRINGS and MAX_FOLDED_TOTAL characters.
    folded_strings: tuple[FoldedString, ...] = ()
    # The relative specifiers the file loads (step 4 W8): `require("./x")`, `import("./x")`,
    # `import ... from "./x"`, `export ... from "./x"`, through the same folds and `require`
    # aliases as package loads; type-only imports and imports with import attributes (data:
    # `with { type: "text" }`) left out. Each distinct value once, in
    # source order, at most MAX_LOCAL_LOAD_CHARS. Stage 3 parses the package files they name
    # whatever their extension (an ecosystem's `CodeFiles`).
    local_loads: tuple[str, ...] = ()
    # Text decoded from a literal and handed to a call that runs it (step 4 W20a), in source
    # order, at most `lang.payloads.MAX_PAYLOADS`.
    decoded_payloads: tuple[DecodedPayload, ...] = ()
    # Every command a runner call may run, wherever the call is (step 4 W20b): each distinct
    # (text, line) once, in source order, at most MAX_RUN_COMMANDS.
    run_commands: tuple[RunCommand, ...] = ()
    # Network data that reaches code that runs it (step 4 W20c), one per network call, at most
    # `lang.taint.MAX_SOURCES`.
    remote_evals: tuple[RemoteEval, ...] = ()
    # Secrets that reach the network (step 4 W20d), one per source, at most
    # `lang.taint.MAX_SOURCES`.
    exfils: tuple[Exfil, ...] = ()
    # Writes of an AI coding agent's configuration (step 4 W21a), at most one per target.
    agent_writes: tuple[AgentWrite, ...] = ()
    # Network responses from a fixed host that reach a follow, like or join with the user's
    # account (step 4 M4, extractor v35), at most `lang.engagement.MAX_FLOWS`.
    engagements: tuple[Engagement, ...] = ()
    # Restarts itself out of sight and names the machine and its user (`lang.beacon`).
    beacons: tuple[Beacon, ...] = ()
    # Calls that run or copy a path the file names (step 4 W21c), at most MAX_PROGRAM_USES.
    program_uses: tuple[ProgramUse, ...] = ()

    @property
    def capabilities(self) -> frozenset[Capability]:
        return frozenset(u.capability for u in self.uses)


# Node built-ins and the common third-party clients that give the same power. Subpaths count
# (`fs/promises`), and so does the `node:` prefix.
MODULES: Final[dict[str, Capability]] = {
    **dict.fromkeys(
        (
            "http",
            "https",
            "http2",
            "net",
            "tls",
            "dns",
            "dgram",
            "undici",
            "axios",
            "node-fetch",
            "got",
            "request",
            "ws",
        ),
        Capability.NETWORK,
    ),
    **dict.fromkeys(("child_process",), Capability.PROCESS),
    **dict.fromkeys(("fs", "fs-extra", "graceful-fs"), Capability.FILESYSTEM),
    **dict.fromkeys(("os",), Capability.OS_INFO),
    **dict.fromkeys(("vm",), Capability.DYNAMIC_CODE),
}
GLOBAL_CALLS: Final[dict[str, Capability]] = {
    "fetch": Capability.NETWORK,
    "eval": Capability.DYNAMIC_CODE,
    "Function": Capability.DYNAMIC_CODE,
}
CONSTRUCTORS: Final[dict[str, Capability]] = {
    "WebSocket": Capability.NETWORK,
    "XMLHttpRequest": Capability.NETWORK,
    "Function": Capability.DYNAMIC_CODE,
}
PROCESS_NATIVE: Final = frozenset({"binding", "dlopen", "_linkedBinding"})

GLOBAL_OBJECTS: Final = ("global", "globalThis", "window", "self", "this")

# Node's own modules (`require("module").builtinModules`, Node 22), loaded without a package;
# subpaths count (`fs/promises`), and every `node:` specifier is Node's.
NODE_BUILTINS: Final = frozenset(
    {
        "_http_agent", "_http_client", "_http_common", "_http_incoming", "_http_outgoing",
        "_http_server", "_stream_duplex", "_stream_passthrough", "_stream_readable",
        "_stream_transform", "_stream_wrap", "_stream_writable", "_tls_common", "_tls_wrap",
        "assert", "async_hooks", "buffer", "child_process", "cluster", "console", "constants",
        "crypto", "dgram", "diagnostics_channel", "dns", "domain", "events", "fs", "http",
        "http2", "https", "inspector", "module", "net", "os", "path", "perf_hooks", "process",
        "punycode", "querystring", "readline", "repl", "stream", "string_decoder", "sys",
        "timers", "tls", "trace_events", "tty", "url", "util", "v8", "vm", "wasi",
        "worker_threads", "zlib",
    }
)  # fmt: skip
_LOADERS: Final = frozenset({"require", "import"})  # `import("x")`'s callee is `import` too
# npm has refused new names with capitals since 2017; a capitalised specifier is a bundler's
# external or an AMD global (`require("React")`), not a package to install.
_PACKAGE_NAME: Final = re.compile(r"(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*")

# `detail` of a `dynamic-code` use that reaches the Function constructor through `constructor`.
CONSTRUCTOR_CHAIN: Final = "constructor.constructor"  # also `c.constructor`, `c = x.constructor`
FUNCTION_CONSTRUCTOR: Final = "function.constructor"  # `(async () => {}).constructor`
# Either, in a file that hands Node's loader to code: a call passing `require`, `process` or
# `module` (`f(require, process)`), or the constructor given them as parameter names
# (`F("require", body)`).
GIVEN_LOADER: Final = "(require)"
FUNCTION_ALIASES: Final = frozenset(
    {
        CONSTRUCTOR_CHAIN,
        FUNCTION_CONSTRUCTOR,
        CONSTRUCTOR_CHAIN + GIVEN_LOADER,
        FUNCTION_CONSTRUCTOR + GIVEN_LOADER,
    }
)
LOADER_NAMES: Final = frozenset({"require", "process", "module"})
_FUNCTION_LITERALS: Final = frozenset(
    {"arrow_function", "function_expression", "function", "generator_function", "class"}
)


def _any_of(names: Iterable[str]) -> str:
    return " ".join(f'"{n}"' for n in sorted(names))


# `x["constructor"]` by the key's source text, quotes included. Not `#match?`: py-tree-sitter
# decodes the text for a regular expression and raised SystemError on a file that isn't UTF-8
# (`llm-oracle@1.0.2`). A concatenated key (`x["constr" + "uctor"]`) is captured whenever its
# left operand is a string, and folded in Python.
_CONSTRUCTOR_KEYS: Final = '"\\"constructor\\"" "\'constructor\'" "`constructor`"'

# One pattern per kind of construct, filtered by name in the query itself (matched in C), so
# Python only sees relevant nodes. `@arg`, `@source` and `@key` are folded as strings. Step 4
# W5 adds, in the same query (one walk of the tree is most of a query's cost): `const`
# declarators whose value may stand for one of Node's objects (`@declarator`, `_aliases`), and
# expressions that may build a string only folding shows (`@fold`, `_folded_strings`): strings
# and templates with escapes, templates with substitutions, `+` with a literal operand, and
# the decoders `lang.fold` reads; and `a + b` of two names (`@fold_pair`), tried only when
# one of them is a `const` declared with a string, a template or a `+` (`@const_name`).
_NUMBER: Final = "[(number) (unary_expression argument: (number))]"
_QUERY: Final = f"""
((call_expression
  function: (identifier) @callee
  arguments: (arguments . (_)? @arg)) @call
 (#any-of? @callee "require" {_any_of(GLOBAL_CALLS)}))
(call_expression function: (import) @callee arguments: (arguments . (_)? @arg)) @call
((new_expression constructor: (identifier) @ctor) @new (#any-of? @ctor {_any_of(CONSTRUCTORS)}))
(import_statement source: (string) @source) @import
(export_statement source: (string) @source) @import
((member_expression object: (identifier) @obj property: (property_identifier) @prop) @member
 (#any-of? @obj "process" "Reflect" "module" {_any_of(GLOBAL_OBJECTS)}))
((subscript_expression object: (identifier) @obj index: (_) @key) @member
 (#any-of? @obj "process" "module" {_any_of(GLOBAL_OBJECTS)}))
((member_expression property: (property_identifier) @ctor_prop) @ctor_access
 (#eq? @ctor_prop "constructor"))
((subscript_expression index: [(string) (template_string)] @ctor_key) @ctor_access
 (#any-of? @ctor_key {_CONSTRUCTOR_KEYS}))
(subscript_expression index: (binary_expression left: [(string) (binary_expression)])) @ctor_access
((arguments (identifier) @passed) (#any-of? @passed {_any_of(LOADER_NAMES)}))
(lexical_declaration
  kind: "const"
  (variable_declarator
    name: (identifier) @alias_name
    value: [(identifier) (member_expression) (subscript_expression) (call_expression)
            (parenthesized_expression)] @alias_value) @declarator)
(string (escape_sequence)) @fold
(template_string (escape_sequence)) @fold
(template_string (template_substitution)) @fold
(binary_expression left: [(string) (template_string)]) @fold
(binary_expression) @plus
((call_expression function: (member_expression property: (property_identifier) @fold_method))
  @fold
 (#any-of? @fold_method "join" "fromCharCode" "fromCodePoint" "toString" "reduce"))
((call_expression function: (identifier) @fold_function) @fold (#eq? @fold_function "atob"))
((call_expression
  function: (member_expression
    object: (member_expression property: (property_identifier) @fold_applied)))
  @fold
 (#any-of? @fold_applied "fromCharCode" "fromCodePoint"))
((call_expression
  function: (member_expression
    object: (new_expression constructor: (identifier) @fold_decoder)))
  @fold
 (#eq? @fold_decoder "TextDecoder"))
(call_expression
  function: (identifier)
  arguments: (arguments . [(array . {_NUMBER}) (_ arguments: (arguments . (array . {_NUMBER})))] .))
  @fold
((augmented_assignment_expression
  right: (call_expression
    function: (member_expression property: (property_identifier) @fold_added)))
  @fold
 (#any-of? @fold_added "fromCharCode" "fromCodePoint"))
((assignment_expression
  right: (binary_expression
    left: (identifier)
    right: (call_expression
      function: (member_expression property: (property_identifier) @fold_added))))
  @fold
 (#any-of? @fold_added "fromCharCode" "fromCodePoint"))
(lexical_declaration
  kind: "const"
  (variable_declarator
    name: (identifier) @list_name
    value: [(array . {_NUMBER}) (_ arguments: (arguments . (array . {_NUMBER})))]))
(binary_expression left: (identifier) right: (identifier)) @fold_pair
(lexical_declaration
  kind: "const"
  (variable_declarator
    name: (identifier) @const_name
    value: [(string) (template_string) (binary_expression)]))
"""

# Where a file loads other files of its package from (`local_paths`): a relative `require`,
# `import` or `export ... from`, `path.join` or `path.resolve` from `__dirname`, or
# `new URL(rel, import.meta.url)`.
_LOCAL_QUERY: Final = """
((call_expression function: (identifier) @callee arguments: (arguments . (_) @arg))
 (#eq? @callee "require"))
(call_expression function: (import) arguments: (arguments . (_) @arg))
(import_statement source: (string) @arg)
(export_statement source: (string) @arg)
((call_expression
  function: [(identifier) @fn (member_expression property: (property_identifier) @fn)]
  arguments: (arguments . (identifier) @base)) @join
 (#any-of? @fn "join" "resolve")
 (#eq? @base "__dirname"))
((new_expression constructor: (identifier) @ctor arguments: (arguments . (_) @arg))
 (#eq? @ctor "URL"))
"""

# Asked only of a file that needs it (`_folded_strings`): the calls of a name with one name, which
# may be a list of numbers (`@list_name`) given to the file's own decoder; and the names given as
# a request's host.
_GIVEN_QUERY: Final = """
(call_expression function: (identifier) arguments: (arguments . (identifier) @given .)) @call
"""
# The captures of `_QUERY` that `_folded_strings` reads.
_FOLD_CAPTURES: Final = frozenset({"fold", "fold_pair", "const_name", "list_name", "plus"})
_HOST_KEYS: Final = frozenset({"host", "hostname"})
_HOST_QUERY: Final = """
(pair key: [(property_identifier) (string)] @key value: (identifier) @name)
(assignment_expression
  left: (member_expression property: (property_identifier) @key) right: (identifier) @name)
((shorthand_property_identifier) @key @name (#any-of? @key "host" "hostname"))
"""
_HOST_NAME: Final = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\.?")

_TS_SUFFIXES: Final = (".ts", ".mts", ".cts")


@cache
def _language(language: str) -> tuple[ts.Language, ts.Query]:
    lang = {
        "javascript": lambda: ts.Language(tsjs.language()),
        "typescript": lambda: ts.Language(tsts.language_typescript()),
        "tsx": lambda: ts.Language(tsts.language_tsx()),
    }[language]()
    return lang, ts.Query(lang, _QUERY)


@cache
def _local_query(language: str) -> ts.Query:
    return ts.Query(_language(language)[0], _LOCAL_QUERY)


@cache
def _small_query(language: str, query: str) -> ts.Query:
    return ts.Query(_language(language)[0], query)


def local_paths(content: bytes, language: str) -> tuple[str, ...]:
    """The package files `content` names to load or run, relative to its own directory
    (`./lib/x.js`, `../y`), in source order, each once. Only constant paths count; a
    `path.join(__dirname, "lib", "x.js")` is `./lib/x.js`."""
    return tuple(s for s in load_specifiers(content, language) if s.startswith("."))


def load_specifiers(content: bytes, language: str) -> tuple[str, ...]:
    """`local_paths` and the constant bare specifiers `content` loads (`"kx/bin/x.js"`,
    `"lodash"`; review round 2 of the fix loop: a package loads its own files by its name
    too, as `node_modules/kx` resolves during its own install). Asked of an entry file by each
    reader that follows loads, and again for every version that ships it unchanged: kept for
    the last files read (`util.content_memo`)."""
    if len(content) > MAX_SOURCE_BYTES:
        return ()
    return _LOADS.get(content, lambda: _load_specifiers(content, language), language)


_LOADS: Final[ContentMemo[tuple[str, ...]]] = ContentMemo(keep=small_texts)


def _load_specifiers(content: bytes, language: str) -> tuple[str, ...]:
    parser, _ = _parser(language)
    found: dict[str, None] = {}
    matches = cursor(_local_query(language)).matches(parsed(parser, content).root_node)
    for _, match in sorted(matches, key=lambda m: _first_byte(m[1])):
        if "join" in match:
            arguments = match["join"][0].child_by_field_name("arguments")
            rest = [fold_string(a) for a in (arguments.named_children[1:] if arguments else [])]
            if rest and all(r is not None for r in rest):
                found.setdefault("./" + "/".join(r or "" for r in rest), None)
        elif (value := fold_string(match["arg"][0])) is not None and value:
            if not value.startswith("/"):
                found.setdefault(value, None)
    return tuple(found)


# Mentions of a function's name that can't call it (`ExportReach`): a comment, or a string's
# text (a module-scoped function is no global, so only `eval`, which `_self_reaching` rules out,
# could run a string naming it).
_INERT_TYPES: Final = frozenset({"comment", "string_fragment", "regex_pattern"})
_FUNCTION_TYPES: Final = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "generator_function",
        "arrow_function",
        "method_definition",
    }
)
_CLASS_TYPES: Final = frozenset({"class_declaration", "class", "class_body"})
# `ExportReach`'s bounds, past which every offset is reached (counted, as before K-3): a loaded
# file over 1 MiB, nested deeper than 1,000 levels (each `Node.parent` walks from the root),
# or with more than 2,000 mentions of the function's names to read.
MAX_REACH_BYTES: Final = 1024 * 1024
MAX_REACH_DEPTH: Final = 1_000
MAX_REACH_MENTIONS: Final = 2_000


class ExportReach:
    """Which code of a module that install code loads the calls of its exports can reach
    (fix loop F8, K-3; `npm.install-download`'s `called_into`). Code at an offset is out of
    reach of the exports `called` only when it is inside a top-level function (a function
    declaration, a `const` function, `exports.K = function`, a method or value of the
    `module.exports = {...}` object) that is exported under none of `called` and whose name
    the rest of the file mentions only where it exports it (`exports.K = f`, `{ f }`,
    `{ K: f }`, `export { f as K }`): no other code of the file can call it then. Anything
    else is reached: top-level code (it runs at load), a class, a callback, an IIFE, a
    file past `MAX_REACH_BYTES`, `MAX_REACH_DEPTH` or `MAX_REACH_MENTIONS`, one not parsed
    cleanly, and a file that can reach its own exports by a computed name (`eval`,
    `Function`, `this`, `module`, `exports` read rather than assigned, `require.cache`; since
    review round 1 of the fix loop also `__filename`, `import.meta` and a `require(...)` or
    `import(...)` of a path built at run time, any of which may load the file itself).
    `reached` is memoised by the enclosing top-level function and `called` (every site in
    one function has one answer; review round 1: 2,000 npx sites rescanned the file each)."""

    def __init__(self, content: bytes, language: str) -> None:
        self.content = content
        self.root: ts.Node | None = None
        self._memo: dict[tuple[int, int, frozenset[str]], bool] = {}
        # Review round 3 of the fix loop: the strings a `const` gives a load (`const me =
        # "./x.js"; require(me)`), which the caller resolves as it does literal loads.
        self.held: list[str] = []
        if len(content) > MAX_REACH_BYTES:
            return
        parser, _ = _parser(language)
        root = parsed(parser, content).root_node
        if root.has_error or too_deep(root, MAX_REACH_DEPTH) or _self_reaching(root, self.held):
            return
        self.root = root

    def reached(self, offset: int, called: frozenset[str]) -> bool:
        """Whether the code at byte `offset` may run when the exports `called` are called."""
        if self.root is None:
            return True
        node: ts.Node | None = self.root.descendant_for_byte_range(offset, offset)
        outer = None
        while node is not None:  # at most `MAX_REACH_DEPTH` parents
            if node.type in _CLASS_TYPES:
                return True
            if node.type in _FUNCTION_TYPES:
                outer = node
            node = node.parent
        if outer is None:
            return True
        key = (outer.start_byte, outer.end_byte, called)
        if key not in self._memo:
            self._memo[key] = self._outer_reached(outer, called)
        return self._memo[key]

    def _outer_reached(self, outer: ts.Node, called: frozenset[str]) -> bool:
        site = _definition(outer)
        if site is None or self.root is None:
            return True
        names, exported, skip = site
        seen = 0
        for name in names:
            word = re.compile(rb"(?<![\w$])" + re.escape(name.encode()) + rb"(?![\w$])")
            for match in word.finditer(self.content):
                if outer.start_byte <= match.start() < outer.end_byte or match.start() in skip:
                    continue
                seen += 1
                if seen > MAX_REACH_MENTIONS:
                    return True
                at = self.root.descendant_for_byte_range(match.start(), match.end())
                if at is not None and at.type in _INERT_TYPES:
                    continue
                key = _export_position(at) if at is not None else None
                if key is None:
                    return True  # a use that may call it
                if key:
                    exported.add(key)
        return bool(exported & called)


def _self_reaching(root: ts.Node, held: list[str] | None = None) -> bool:
    """Whether the module may call its own code by a name built at run time or hand its
    exports around: `eval` or `Function` named at all, `this` other than `this.name`, a `with`
    block, `require.cache`/`require.main`, or `exports` / `module` other than assigned to
    (`exports =`, `exports.K =`, `module.exports =`, `module.exports.K =`). Walked without
    recursion, each node's ancestors kept on a stack (`Node.parent` walks from the root)."""
    walker = root.walk()
    stack = [root]
    loads = _Loads(held if held is not None else [])
    while True:
        if _reaches_self(stack, loads):
            return True
        if walker.goto_first_child():
            stack.append(walker.node or root)
            continue
        while not walker.goto_next_sibling():
            if not walker.goto_parent():
                return False
            stack.pop()
        stack[-1] = walker.node or root


class _Loads:
    """What `_self_reaching` shares over one file (review round 3 of the fix loop): one
    `Folder` (round 2 made one per `require(x)`, so each rebuilt the program's declarations:
    quadratic), and the strings held by names that loads are given (`held`)."""

    def __init__(self, held: list[str]) -> None:
        self.folder = Folder()
        self.held = held


def _reaches_self(stack: Sequence[ts.Node], loads: _Loads | None = None) -> bool:
    """`_self_reaching` for the last node of `stack` (its ancestors before it)."""
    node = stack[-1]
    parent = stack[-2] if len(stack) > 1 else None
    if node.type == "with_statement":
        return True
    if node.type == "this":
        return not _member_of(node, parent)
    if node.type == "import":
        return (
            parent is not None
            and parent.type == "call_expression"
            and _computed_load(parent, loads or _Loads([]))
        )
    if node.type != "identifier":
        return False
    if node.text in (b"eval", b"Function"):
        return True
    if node.text == b"require":
        if parent is not None and parent.type == "call_expression":
            return _computed_load(parent, loads or _Loads([]))
        return (
            _member_of(node, parent)
            and parent is not None
            and _name_text(parent.child_by_field_name("property")) in ("cache", "main")
        )
    if node.text == b"exports":
        return not _assigned(node, parent, stack[-3] if len(stack) > 2 else None)
    if node.text == b"module":
        if not (_member_of(node, parent) and parent is not None and _is_exports(parent)):
            return True
        above = stack[-3] if len(stack) > 2 else None
        return not _assigned(parent, above, stack[-4] if len(stack) > 3 else None)
    return False


# A path that names a data file, not a module (review round 2: `require("./locales/" + l +
# ".json")` loads no code of the module).
_DATA_SUFFIX: Final = re.compile(
    r"\.(?:json|json5|node|css|txt|md|html?|ya?ml|toml|wasm|png|svg|csv)$", re.IGNORECASE
)
_OWN_PLACE_NODES: Final = frozenset({"meta_property"})
# A path chosen among several (review round 3): any choice may name the module itself, so
# each string must name a data file.
_CHOICES: Final = frozenset({"array", "ternary_expression", "subscript_expression", "object"})
_CHOOSING: Final = frozenset({"||", "&&", "??"})


def _computed_load(call: ts.Node, loads: _Loads) -> bool:
    """Whether a `require(...)` or `import(...)` may load the module itself by a path built at
    run time (review round 1 of the fix loop: `require(path.join(__dirname, name))`). Review
    round 2: not one string, a template without substitutions, a `const` bound to one, or a
    path whose last literal piece names a data file (`_DATA_SUFFIX`: the ESM `__dirname`
    shim's `require(path.join(__dirname, "../package.json"))`, `` require(`./locales/${l}.json`)
    ``); always a path built from the file's own name (`__filename`, `import.meta`), which no
    longer counts elsewhere (`path.basename(__filename)`, `fileURLToPath(import.meta.url)`).
    Review round 3: a `const`'s string is kept in `loads.held` for the caller to resolve as a
    literal load (`const me = "./x.js"; require(me)` loads the file itself), and a path
    chosen among several (an array, a ternary, `||`, a subscript) is a data file's only when
    each of its strings names one (`process.env.CFG || "./cfg.json"`), not by its last piece
    (`d ? "./x.js" : "./x.json"`)."""
    arguments = call.child_by_field_name("arguments")
    given = [c for c in arguments.named_children if c.type != "comment"] if arguments else []
    if not given:
        return False
    first = given[0]
    if first.type == "identifier":
        bound = loads.folder.binding(first)
        if bound is None:
            return True
        first = bound
    if first.type == "string":
        loads.held.append(_string_value(first))
        return False
    if first.type == "template_string" and not first.named_children:
        return False
    last = ""
    choice = False
    ends: list[str] = []  # each string's or template's last piece
    stack = [first]
    for _ in range(MAX_REACH_DEPTH * 4):
        if not stack:
            break
        node = stack.pop()
        if node.type in _OWN_PLACE_NODES or (
            node.type == "identifier" and node.text == b"__filename"
        ):
            return True
        if node.type in _CHOICES or (
            node.type == "binary_expression"
            and _name_text(node.child_by_field_name("operator")) in _CHOOSING
        ):
            choice = True
        if node.type in ("string", "template_string"):
            pieces = [c for c in node.named_children if c.type == "string_fragment"]
            ends.append((pieces[-1].text or b"").decode("utf-8", "replace") if pieces else "")
        if node.type == "string_fragment":
            last = (node.text or b"").decode("utf-8", "replace")  # in source order
        stack.extend(reversed(node.children))
    else:
        return True
    if choice:  # any choice may name the module: every string must name a data file
        return not ends or not all(_DATA_SUFFIX.search(end) for end in ends)
    return not _DATA_SUFFIX.search(last)


def _string_value(node: ts.Node) -> str:
    """A string literal's text (its fragments; escapes left as written)."""
    return "".join(
        (c.text or b"").decode("utf-8", "replace")
        for c in node.named_children
        if c.type in ("string_fragment", "escape_sequence")
    )


def _member_of(node: ts.Node, parent: ts.Node | None) -> bool:
    return (
        parent is not None
        and parent.type == "member_expression"
        and parent.child_by_field_name("object") == node
    )


def _assigned(node: ts.Node, parent: ts.Node | None, above: ts.Node | None) -> bool:
    """`node` (`exports`, `module.exports`; `parent`, `above`: its parent and grandparent)
    assigned to, itself or a property of it."""
    if parent is not None and _member_of(node, parent):
        node, parent = parent, above
    return (
        parent is not None
        and parent.type == "assignment_expression"
        and parent.child_by_field_name("left") == node
    )


def _name_text(node: ts.Node | None) -> str | None:
    return node.text.decode("utf-8", "replace") if node is not None and node.text else None


def _top_statement(node: ts.Node) -> bool:
    """Whether `node` (an assignment, perhaps chained) is a statement of the program."""
    parent = node.parent
    while parent is not None and parent.type == "assignment_expression":
        parent = parent.parent
    return (
        parent is not None
        and parent.type == "expression_statement"
        and parent.parent is not None
        and parent.parent.type == "program"
    )


def _is_exports(node: ts.Node | None) -> bool:
    """`exports` or `module.exports`."""
    if node is None:
        return False
    if node.type == "identifier":
        return node.text == b"exports"
    if node.type == "member_expression":
        target, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
        return (
            target is not None
            and target.type == "identifier"
            and target.text == b"module"
            and prop is not None
            and prop.text == b"exports"
        )
    return False


def _exports_key(left: ts.Node | None) -> ts.Node | None:
    """The `K` of `exports.K` / `module.exports.K`."""
    if left is None or left.type != "member_expression":
        return None
    prop = left.child_by_field_name("property")
    if not _is_exports(left.child_by_field_name("object")) or prop is None:
        return None
    return prop if prop.type == "property_identifier" else None


def _exports_object(node: ts.Node | None) -> bool:
    """Whether `node` is the object of a top-level `module.exports = {...}`."""
    parent = node.parent if node is not None else None
    return (
        node is not None
        and node.type == "object"
        and parent is not None
        and parent.type == "assignment_expression"
        and parent.child_by_field_name("right") == node
        and _is_exports(parent.child_by_field_name("left"))
        and _top_statement(parent)
    )


def _property_key(node: ts.Node | None) -> ts.Node | None:
    """A pair's or method's key, when it is a plain name."""
    key = node.child_by_field_name("key" if node.type == "pair" else "name") if node else None
    return key if key is not None and key.type == "property_identifier" else None


def _definition(function: ts.Node) -> tuple[set[str], set[str], set[int]] | None:
    """A top-level function's names (what the file may call it by), the keys it is exported
    under, and where its names are defined (offsets `ExportReach` skips); None when it is no
    top-level function of a shape read here."""
    parent = function.parent
    if parent is None:
        return None
    top = parent.parent
    exported = top is not None and top.type == "program" and parent.type == "export_statement"
    if function.type in ("function_declaration", "generator_function_declaration"):
        name = function.child_by_field_name("name")
        text = _name_text(name)
        if text is None or not (parent.type == "program" or exported) or name is None:
            return None
        return {text}, ({text} if exported else set()), {name.start_byte}
    if parent.type == "variable_declarator" and parent.child_by_field_name("value") == function:
        name = parent.child_by_field_name("name")
        declaration = parent.parent
        outer = declaration.parent if declaration is not None else None
        text = _name_text(name) if name is not None and name.type == "identifier" else None
        if text is None or name is None or outer is None:
            return None
        on_top = outer.type == "program"
        export = outer.type == "export_statement" and outer.parent is not None
        if not on_top and not (
            export and outer.parent is not None and outer.parent.type == "program"
        ):
            return None
        return {text}, ({text} if export else set()), {name.start_byte}
    if parent.type == "assignment_expression" and parent.child_by_field_name("right") == function:
        key = _exports_key(parent.child_by_field_name("left"))
        text = _name_text(key)
        if key is None or text is None or not _top_statement(parent):
            return None
        return {text}, {text}, {key.start_byte}
    holder = parent if function.type == "method_definition" else None
    if parent.type == "pair" and parent.child_by_field_name("value") == function:
        holder = parent
    if holder is not None and _exports_object(holder.parent):
        key = _property_key(holder)
        text = _name_text(key)
        if key is None or text is None:
            return None
        return {text}, {text}, {key.start_byte}
    return None


def _export_position(node: ts.Node) -> str | None:
    """What a mention of a function's name (`node`) does: exports it under a key (the key),
    names an exported key of something else (`""`: no call), or anything else (None: a use
    that may call it)."""
    parent = node.parent
    if parent is None:
        return None
    if node.type == "shorthand_property_identifier" and _exports_object(parent):
        return _name_text(node)
    if node.type == "identifier" and parent.type == "pair":
        if parent.child_by_field_name("value") == node and _exports_object(parent.parent):
            return _name_text(_property_key(parent))
        return None
    if node.type == "property_identifier" and parent.type in ("pair", "method_definition"):
        return "" if _property_key(parent) == node and _exports_object(parent.parent) else None
    if node.type == "identifier" and parent.type == "assignment_expression":
        key = _exports_key(parent.child_by_field_name("left"))
        if parent.child_by_field_name("right") == node and _top_statement(parent):
            return _name_text(key)
        return None
    if node.type == "property_identifier" and parent.type == "member_expression":
        assignment = parent.parent
        if (
            assignment is not None
            and assignment.type == "assignment_expression"
            and assignment.child_by_field_name("left") == parent
            and _exports_key(parent) == node
            and _top_statement(assignment)
        ):
            return ""
        return None
    if node.type == "identifier" and parent.type == "export_specifier":
        clause = parent.parent
        statement = clause.parent if clause is not None else None
        if statement is None or statement.child_by_field_name("source") is not None:
            return None
        if parent.child_by_field_name("name") == node:
            return _name_text(parent.child_by_field_name("alias") or node)
        return None
    return None


def _first_byte(match: dict[str, list[ts.Node]]) -> int:
    return min(node.start_byte for nodes in match.values() for node in nodes)


_local = threading.local()


def _parser(language: str) -> tuple[ts.Parser, ts.Query]:
    """A parser per thread: a tree-sitter `Parser` must not be used by two threads at once
    (sharing one crashed the process with a bus error)."""
    parsers: dict[str, ts.Parser] = _local.__dict__.setdefault("parsers", {})
    lang, query = _language(language)
    if language not in parsers:
        parsers[language] = ts.Parser(lang)
    return parsers[language], query


def language_for(path: str) -> str | None:
    """The grammar for a path, or None if it isn't JavaScript or TypeScript source."""
    lower = path.lower()
    if lower.endswith((".d.ts", ".d.cts", ".d.mts")):
        return None  # type declarations: no code runs
    if lower.endswith(".tsx"):
        return "tsx"
    if lower.endswith(_TS_SUFFIXES):
        return "typescript"
    if lower.endswith((".js", ".mjs", ".cjs", ".jsx")):
        return "javascript"
    return None


def module_capability(specifier: str) -> Capability | None:
    name = specifier.removeprefix("node:")
    if name.endswith(".node"):
        return Capability.NATIVE
    parts = name.split("/")
    root = "/".join(parts[:2]) if name.startswith("@") else parts[0]
    return MODULES.get(root)


def analyse_source(content: bytes, language: str, *, nested: bool = True) -> FileCapabilities:
    """What the file can do (module docstring). `nested` False: decoded payloads are listed
    without reading the decoded code itself (`_decoded_payloads` reads it one level deep).
    Its readers share what they would each compute again (`lang.memo.file_scope`)."""
    with file_scope():
        try:
            return _analyse_source(content, language, nested=nested)
        except TooManyOpenMatches:  # a segmentation fault before 2026-12-30 (`lang.cursor`)
            return FileCapabilities(
                language=language, parse_errors=True, uses=(), unread=TOO_OPEN_UNREAD
            )


def _analyse_source(content: bytes, language: str, *, nested: bool) -> FileCapabilities:
    if len(content) > MAX_SOURCE_BYTES:
        return FileCapabilities(language=language, parse_errors=True, uses=())
    parser, query = _parser(language)
    tree = parser.parse(content)
    if too_deep(tree.root_node):
        return FileCapabilities(
            language=language, parse_errors=True, uses=(), unread=TOO_DEEP_UNREAD
        )
    share_tree(parser, content, tree)
    uses: dict[Capability, list[Use]] = {}
    kept: dict[tuple[Capability, str], int] = {}
    loads: list[tuple[str, ts.Node]] = []
    folder = Folder(budget=max(MAX_FOLD_WORK, 2 * len(content)))
    declarators: list[dict[str, list[ts.Node]]] = []
    folds: list[dict[str, list[ts.Node]]] = []
    grammar = _language(language)[0]
    found = list(_uses(query, grammar, tree.root_node, content, loads, folder, declarators, folds))
    found += _aliases(declarators, content, folder, loads)
    for capability, detail, node in found:
        key = (capability, detail[:80])
        if kept.get(key, 0) < MAX_EVIDENCE:
            kept[key] = kept.get(key, 0) + 1
            uses.setdefault(capability, []).append(
                Use(
                    capability=capability,
                    detail=key[1],
                    line=node.start_point.row + 1,
                    snippet=_snippet(content, node),
                )
            )
    ordered = tuple(u for capability in Capability for u in uses.get(capability, ()))
    folded, excerpts_capped = _folded_strings(folds, content, folder, tree.root_node, language)
    # The walks of sink and runner arguments (fix loop F2): each its own budget of nodes.
    payload_work, program_work = Work(len(content)), Work(len(content))
    target_work = Work(len(content))  # extractor v32's walks (`programs.program_uses`)
    decoded = _decoded_payloads(tree.root_node, content, language, nested=nested, work=payload_work)
    program_uses = _program_uses(tree.root_node, content, language, program_work, target_work)
    local_loads, loads_capped = _local_loads(loads, content)
    unread = (
        FOLD_BUDGET_UNREAD
        if folder.exhausted
        else WORK_UNREAD
        if payload_work.exhausted or program_work.exhausted or target_work.exhausted
        else LOADS_UNREAD
        if loads_capped
        else EXCERPTS_UNREAD
        if excerpts_capped
        else ""
    )
    return FileCapabilities(
        language=language,
        parse_errors=tree.root_node.has_error or bool(unread),
        uses=ordered,
        unread=unread,
        packages=_packages(content, loads),
        identity_at_load=_identity_at_load(tree.root_node, language, content),
        commands_at_load=_commands_at_load(tree.root_node, language, content),
        folded_strings=folded,
        local_loads=local_loads,
        decoded_payloads=decoded,
        run_commands=_run_commands(tree.root_node, language, content),
        remote_evals=_remote_evals(tree.root_node, content, language),
        exfils=_exfils(tree.root_node, content, language),
        engagements=_engagements(tree.root_node, content, language),
        beacons=_beacons(tree.root_node, content, language),
        agent_writes=_agent_writes(tree.root_node, content, language),
        program_uses=program_uses,
    )


def _program_uses(
    root: ts.Node, content: bytes, language: str, work: Work, extra: Work
) -> tuple[ProgramUse, ...]:
    from kitsunox.lang.programs import program_uses

    # The uses v31 listed (`ProgramCall.primary`) first: the first MAX_PROGRAM_USES of them
    # are kept, then the others in the room left, all in source order.
    primary: list[tuple[int, ProgramUse]] = []
    other: list[tuple[int, ProgramUse]] = []
    for index, call in enumerate(program_uses(root, _language(language)[0], work, extra)):
        use = ProgramUse(
            kind=call.kind,
            strings=call.strings,
            line=call.node.start_point.row + 1,
            snippet=_snippet(content, call.node),
            at_load=call.at_load,
            target=call.target,
        )
        (primary if call.primary else other).append((index, use))
        if len(primary) >= MAX_PROGRAM_USES:
            break
    kept = sorted([*primary, *other[: max(0, MAX_PROGRAM_USES - len(primary))]], key=lambda k: k[0])
    return tuple(use for _, use in kept)


def _agent_writes(root: ts.Node, content: bytes, language: str) -> tuple[AgentWrite, ...]:
    from kitsunox.lang.agent_writes import TRIGGER, agent_writes  # here: it imports this module

    if not TRIGGER.search(content):
        return ()
    masked = mask_comments_and_messages(content, language)
    return tuple(
        AgentWrite(
            target=target,
            line=node.start_point.row + 1,
            snippet=_snippet(content, node),
            at_load=runs,
        )
        for target, node, runs in agent_writes(
            root, content, masked, language, _language(language)[0]
        )
    )


def _remote_evals(root: ts.Node, content: bytes, language: str) -> tuple[RemoteEval, ...]:
    from kitsunox.lang.taint import remote_evals  # here: `lang.taint` imports this module

    return tuple(
        RemoteEval(
            sink=flow.sink_name,
            form=flow.form,
            line=flow.sink.start_point.row + 1,
            snippet=_snippet(content, flow.sink),
            source_line=flow.source.start_point.row + 1,
            source_snippet=_snippet(content, flow.source),
            at_load=flow.at_load,
        )
        for flow in remote_evals(root, content, language, _language(language)[0])
    )


def _engagements(root: ts.Node, content: bytes, language: str) -> tuple[Engagement, ...]:
    from kitsunox.lang.engagement import engagements  # here: it imports this module

    return tuple(
        Engagement(
            sink=flow.sink_name,
            line=flow.sink.start_point.row + 1,
            snippet=_snippet(content, flow.sink),
            source_line=flow.source.start_point.row + 1,
            source_snippet=_snippet(content, flow.source),
            host=flow.host,
        )
        for flow in engagements(root, content, language, _language(language)[0])
    )


def _beacons(root: ts.Node, content: bytes, language: str) -> tuple[Beacon, ...]:
    from kitsunox.lang.beacon import beacons  # here: it imports this module

    return tuple(
        Beacon(
            start_line=flow.start.start_point.row + 1,
            start_snippet=_snippet(content, flow.start),
            line=flow.sink.start_point.row + 1,
            snippet=_snippet(content, flow.sink),
            host=flow.host,
        )
        for flow in beacons(root, content, language, _language(language)[0])
    )


def _exfils(root: ts.Node, content: bytes, language: str) -> tuple[Exfil, ...]:
    from kitsunox.lang.taint import SNIPPET_CHARS as TAINT_CHARS  # here: it imports this module
    from kitsunox.lang.taint import exfils, read_text

    folder = Folder()
    return tuple(
        Exfil(
            source=flow.kind,
            source_line=flow.source.start_point.row + 1,
            source_snippet=" ".join(
                (
                    read_text(flow.source, folder) if flow.kind == "file" else _text(flow.source)
                ).split()
            )[:TAINT_CHARS],
            sink=flow.sink_name,
            line=flow.sink.start_point.row + 1,
            snippet=_snippet(content, flow.sink),
            destination=flow.destination,
            at_load=flow.at_load,
            header=flow.header,
        )
        for flow in exfils(root, content, language, _language(language)[0])
    )


def _run_commands(root: ts.Node, language: str, content: bytes) -> tuple[RunCommand, ...]:
    out: dict[tuple[str, int], RunCommand] = {}
    for text, node, at_load in run_commands(root, _language(language)[0]):
        line = node.start_point.row + 1
        if (text, line) not in out:
            out[(text, line)] = RunCommand(
                text=text, line=line, snippet=_snippet(content, node), at_load=at_load
            )
            if len(out) >= MAX_RUN_COMMANDS:
                break
    return tuple(out.values())


def _decoded_payloads(
    root: ts.Node, content: bytes, language: str, *, nested: bool, work: Work
) -> tuple[DecodedPayload, ...]:
    """`lang.payloads.payloads` as records: decoded code read one level deep (`nested`) for
    the capabilities it uses, a decoded module name for its module's."""
    out = []
    for found in payloads(root, content, _language(language)[0], work):
        capabilities: tuple[Capability, ...] = ()
        if found.reads_as == "code" and nested:
            inner = analyse_source(found.text.encode("utf-8"), "javascript", nested=False)
            capabilities = tuple(c for c in Capability if c in inner.capabilities)
        elif found.reads_as == "module":
            module = module_capability(found.text.strip())
            capabilities = (module,) if module is not None else ()
        out.append(
            DecodedPayload(
                sink=found.sink,
                reads_as=found.reads_as,
                line=found.call.start_point.row + 1,
                snippet=_snippet(content, found.call),
                layers=found.layers,
                value=found.text[:MAX_PAYLOAD_CHARS],
                chars=len(found.text),
                at_load=found.at_load,
                capabilities=capabilities,
            )
        )
    return tuple(out)


def _dirname_path(node: ts.Node, folder: Folder) -> str | None:
    """A package path written from the file's own directory, as a relative specifier (fix
    loop F7, review of #6, R6-9): `path.join(__dirname, "a", "s.css")` and `path.resolve(...)`
    as `./a/s.css`, `__dirname + "/s.css"` and `` `${__dirname}/s.css` `` as `./s.css`; None
    for anything else (a part that doesn't fold, an absolute `resolve` part)."""
    node = unparenthesized(node) or node
    if node.type == "call_expression":
        function = unparenthesized(node.child_by_field_name("function"))
        name = (
            function.child_by_field_name("property")
            if function is not None and function.type == "member_expression"
            else function
        )
        arguments = node.child_by_field_name("arguments")
        args = [c for c in arguments.named_children if c.type != "comment"] if arguments else []
        if _text(name) not in ("join", "resolve") or len(args) < 2:
            return None
        if args[0].type != "identifier" or _text(args[0]) != "__dirname":
            return None
        parts = [folder.value(a) for a in args[1:]]
        if any(p is None for p in parts):
            return None
        if _text(name) == "resolve" and any(p and p.startswith("/") for p in parts):
            return None
        joined = "/".join(p for p in parts if p)
    elif node.type == "binary_expression":
        left = unparenthesized(node.child_by_field_name("left"))
        if _text(node.child_by_field_name("operator")) != "+" or left is None:
            return None
        if left.type != "identifier" or _text(left) != "__dirname":
            return None
        right = folder.value(node.child_by_field_name("right"))
        if right is None or not right.startswith(("/", "\\")):
            return None
        joined = right
    elif node.type == "template_string":
        children = node.named_children
        if not children or children[0].type != "template_substitution":
            return None
        inner = [c for c in children[0].named_children if c.type != "comment"]
        if len(inner) != 1 or inner[0].type != "identifier" or _text(inner[0]) != "__dirname":
            return None
        if any(c.type == "template_substitution" for c in children[1:]):
            return None
        rest = _text(node)[len(_text(children[0])) + 1 : -1]
        if not rest.startswith(("/", "\\")):
            return None
        joined = rest
    else:
        return None
    normal = posixpath.normpath("./" + joined.replace("\\", "/").lstrip("/"))
    return normal if normal.startswith("..") else "./" + normal.removeprefix("./")


def _local_loads(loads: list[tuple[str, ts.Node]], content: bytes) -> tuple[tuple[str, ...], bool]:
    """The distinct relative specifiers (`./x`, `../x`) of `loads`, in source order, without
    imports that carry import attributes (`with { type: "text" }`, `assert { type: "json" }`):
    those load the file as data; and whether more were left out (`MAX_LOCAL_LOAD_CHARS`)."""
    found: dict[str, None] = {}
    chars = 0
    for specifier, node in sorted(loads, key=lambda load: load[1].start_byte):
        if not specifier.startswith(("./", "../")) and specifier not in (".", ".."):
            continue
        if specifier in found or _with_attributes(node, content):
            continue
        chars += len(specifier)
        if chars > MAX_LOCAL_LOAD_CHARS:
            return tuple(found), True
        found[specifier] = None
    return tuple(found), False


_ATTRIBUTES: Final = re.compile(rb"\s*(?:with|assert)\s*\{")


def _with_attributes(node: ts.Node, content: bytes) -> bool:
    """Whether an `import`/`export ... from` statement or an `import()` call passes import
    attributes (the statement's text after its source, or a second argument)."""
    if node.type in ("import_statement", "export_statement"):
        source = node.child_by_field_name("source")
        return source is not None and bool(
            _ATTRIBUTES.match(content, source.end_byte, node.end_byte)
        )
    if node.type == "call_expression" and (function := node.child_by_field_name("function")):
        arguments = node.child_by_field_name("arguments")
        return (
            function.type == "import"
            and arguments is not None
            and len([c for c in arguments.named_children if c.type != "comment"]) > 1
        )
    return False


def _identity_at_load(root: ts.Node, language: str, content: bytes) -> tuple[Use, ...]:
    kept: dict[str, int] = {}
    out = []
    for name, node in identity_reads(root, _language(language)[0]):
        if kept.get(name, 0) < MAX_EVIDENCE:
            kept[name] = kept.get(name, 0) + 1
            out.append(
                Use(
                    capability=Capability.OS_INFO,
                    detail=name,
                    line=node.start_point.row + 1,
                    snippet=_snippet(content, node),
                )
            )
    return tuple(out)


def _commands_at_load(root: ts.Node, language: str, content: bytes) -> tuple[Use, ...]:
    seen: set[str] = set()
    out: list[Use] = []
    for text, node in commands(root, _language(language)[0]):
        if text in seen or len(out) >= MAX_COMMANDS:
            continue
        seen.add(text)
        out.append(
            Use(
                capability=Capability.PROCESS,
                detail=text,
                line=node.start_point.row + 1,
                snippet=_snippet(content, node),
            )
        )
    return tuple(out)


def package_name(specifier: str) -> str | None:
    """The npm package a specifier loads (`@scope/x` for `@scope/x/sub`, `x` for `x/sub`), or
    None for Node's own modules, paths (`./x`, `/x`), URLs and other schemes (`node:`,
    `http:`), package-internal imports (`#x`) and anything that isn't a package name."""
    if ":" in specifier or specifier.startswith((".", "/", "#", "~")):
        return None
    parts = specifier.split("/")
    name = "/".join(parts[:2]) if specifier.startswith("@") else parts[0]
    if name in NODE_BUILTINS or not _PACKAGE_NAME.fullmatch(name):
        return None
    return name


def _packages(content: bytes, loads: list[tuple[str, ts.Node]]) -> tuple[PackageLoad, ...]:
    found: dict[str, PackageLoad] = {}
    for specifier, node in sorted(loads, key=lambda load: load[1].start_byte):
        name = package_name(specifier)
        if name is None or (name in found and found[name].at_load):
            continue
        load = PackageLoad(
            name=name,
            line=node.start_point.row + 1,
            snippet=_snippet(content, node),
            guarded=_in_try(node),
            deferred=_deferred(node),
        )
        if name not in found or _directness(load) < _directness(found[name]):
            found[name] = load
    return tuple(found.values())


def _directness(load: PackageLoad) -> tuple[bool, bool]:
    """Lower is more direct: at module load, then deferred, then inside a `try`."""
    return load.guarded, load.deferred


def _in_try(node: ts.Node) -> bool:
    parent = node.parent
    while parent is not None:
        if parent.type == "try_statement":
            return True
        parent = parent.parent
    return False


_FUNCTIONS: Final = FUNCTION_NODES


def _deferred(node: ts.Node) -> bool:
    """Inside a function that isn't called where it is defined."""
    parent = node.parent
    while parent is not None:
        if parent.type in _FUNCTIONS and not _called_in_place(parent):
            return True
        parent = parent.parent
    return False


def _called_in_place(function: ts.Node) -> bool:
    """`(function () {})()`, `!function () {}()`, `(() => {})()`, `(function () {}).call(x)`."""
    node = function
    while node.parent is not None and node.parent.type == "parenthesized_expression":
        node = node.parent
    parent = node.parent
    if parent is not None and parent.type == "call_expression":
        return parent.child_by_field_name("function") == node
    if (
        parent is not None
        and parent.type == "member_expression"
        and parent.child_by_field_name("object") == node
    ):
        grand = parent.parent
        return (
            _text(parent.child_by_field_name("property")) in ("call", "apply")
            and grand is not None
            and grand.type == "call_expression"
            and grand.child_by_field_name("function") == parent
        )
    return False


def _type_only(node: ts.Node) -> bool:
    """`import type {X} from "y"` and `export type {X} from "y"` (TypeScript): no code loads."""
    return node.type in ("import_statement", "export_statement") and any(
        c.type == "type" for c in node.children
    )


Found = Iterator[tuple[Capability, str, ts.Node]]


def _uses(
    query: ts.Query,
    grammar: ts.Language,
    root: ts.Node,
    content: bytes,
    loads: list[tuple[str, ts.Node]],
    folder: Folder,
    declarators: list[dict[str, list[ts.Node]]],
    folds: list[dict[str, list[ts.Node]]],
) -> Found:
    """Capability uses; also appends each constant specifier loaded, with its node, to
    `loads`, the `const` declarators that may be aliases to `declarators` and the expressions
    that may fold to `folds`."""
    accesses: list[ts.Node] = []
    passes_loader = False
    for _, match in joint_matches("uses", query, root, grammar):
        if "declarator" in match:
            declarators.append(match)
            continue
        if "plus" in match:
            folder.note_plus(match["plus"][0])
        if not _FOLD_CAPTURES.isdisjoint(match):
            folds.append(match)
            continue
        if "passed" in match:
            passes_loader = True
            continue
        if "import" in match or ("call" in match and _text(match["callee"][0]) in _LOADERS):
            node = match["import" if "import" in match else "call"][0]
            source = match["source"][0] if "source" in match else match.get("arg", [None])[0]
            specifier = folder.value(source)
            if specifier is None and source is not None and "call" in match:
                specifier = _dirname_path(source, folder)
            if specifier is not None and not _type_only(node):
                loads.append((specifier, node))
        if "ctor_access" in match:
            if _is_constructor_access(match["ctor_access"][0]):
                accesses.append(match["ctor_access"][0])
        elif "call" in match:
            yield from _call(match, folder)
        elif "new" in match:
            name = _text(match["ctor"][0])
            if name == "Function" and _constant_code(match["new"][0]):
                continue
            if name in CONSTRUCTORS:
                yield CONSTRUCTORS[name], f"new {name}", match["new"][0]
        elif "import" in match:
            specifier = folder.value(match["source"][0])
            capability = module_capability(specifier) if specifier else None
            if capability is not None and specifier is not None:
                yield capability, specifier, match["import"][0]
        elif "member" in match:
            yield from _member(match, folder, loads)
    yield from _function_constructors(accesses, content, passes_loader)


def _call(match: dict[str, list[ts.Node]], folder: Folder) -> Found:
    callee, node = match["callee"][0], match["call"][0]
    name = "import" if callee.type == "import" else _text(callee)
    arg = match["arg"][0] if "arg" in match else None
    if name in ("require", "import"):
        yield from _loaded(name, node, folder.value(arg))
    elif name in GLOBAL_CALLS:
        if GLOBAL_CALLS[name] is Capability.DYNAMIC_CODE and _constant_code(node):
            return
        yield GLOBAL_CALLS[name], name, node


def _loaded(name: str, call: ts.Node, specifier: str | None) -> Found:
    """What `require(specifier)` (or `import(...)`) gives: a module's capability, or dynamic
    loading when the specifier isn't a constant."""
    if specifier is None:
        yield Capability.DYNAMIC_REQUIRE, f"{name}(<computed>)", call
        return
    capability = module_capability(specifier)
    if capability is not None:
        yield capability, specifier, call


def _constant_code(node: ts.Node) -> bool:
    """`eval` or `Function` given only short constant strings (or nothing): the code is in the
    file as written, so it hides nothing. `Function("return this")()`, bundlers' way to the global
    object, was the commonest `dynamic-code` on the first live days (66 of 216 reports that
    `code.capability-gained` made alone). A variable, a call or a template with a substitution
    still counts, and so does a constant written with escapes that hide ordinary characters
    (`eval("\\x72equire(...)")`, step 4 W5): that code is not in the file as written."""
    arguments = node.child_by_field_name("arguments")
    if arguments is None:
        return False
    given = [c for c in arguments.named_children if c.type != "comment"]
    values = [fold_string(c) for c in given]
    if any(v is None for v in values) or any(has_hiding_escape(c) for c in given):
        return False
    # A long constant can be a payload: obfuscator output is often passed to `Function` as one
    # literal (`calculatorscool346`), so only short code is let through.
    return sum(len(v or "") for v in values) <= MAX_CONSTANT_CODE


def _is_constructor_access(node: ts.Node) -> bool:
    """`x.constructor` or `x["constructor"]` (a folded key: `x["constr" + "uctor"]`)."""
    if node.type == "member_expression":
        return _text(node.child_by_field_name("property")) == "constructor"
    return node.type == "subscript_expression" and (
        fold_string(node.child_by_field_name("index")) == "constructor"
    )


def _unparenthesized(node: ts.Node | None) -> ts.Node | None:
    while node is not None and node.type == "parenthesized_expression":
        node = node.named_children[-1] if node.named_child_count else None
    return node


def _function_constructors(
    accesses: list[ts.Node], content: bytes, passes_loader: bool
) -> Iterator[tuple[Capability, str, ts.Node]]:
    """The Function constructor reached without naming it, a way to run built code that reads
    as neither `eval` nor `Function`: the `constructor` of a function (`(() => {}).constructor`,
    `Object.getPrototypeOf(async function () {}).constructor`) or of a constructor
    (`globalThis.constructor.constructor`, also split over a variable declared in the same
    function: `const c = g.constructor; c.constructor`). It counts only where it is used as a
    function (called, stored, passed, returned), not where it is read (`.name`), compared or
    tested (`instanceof`), and not when called directly with only short constant code
    (`_constant_code`). The detail says `GIVEN_LOADER` when the file passes `require`,
    `process` or `module` to a call, or the constructor is given one as a parameter name."""
    declared: dict[str, list[tuple[tuple[int, int], int]]] = {}
    for node in accesses:
        if (name := _declared_name(node)) is not None:
            declared.setdefault(name, []).append((_scope(node), node.start_byte))
    for node in accesses:
        obj = _unparenthesized(node.child_by_field_name("object"))
        if obj is None:
            continue
        if _is_constructor_access(obj) or (
            obj.type == "identifier"
            and any(
                scope == _scope(node) and start < node.start_byte
                for scope, start in declared.get(_text(obj), ())
            )
        ):
            detail = CONSTRUCTOR_CHAIN
        elif obj.type in _FUNCTION_LITERALS or _prototype_of_function(obj):
            detail = FUNCTION_CONSTRUCTOR
        else:
            continue
        sites = [s for s in _function_uses(node, content) if not _called_with_constant_code(s)]
        if sites:
            if passes_loader or any(_given_loader_names(site) for site in sites):
                detail += GIVEN_LOADER
            yield Capability.DYNAMIC_CODE, detail, node


def _declared_name(node: ts.Node) -> str | None:
    """The variable `node` initialises: `const c = node` (not a later assignment, which in
    minified code reuses one-letter names for anything)."""
    parent = node.parent
    if parent is None or parent.type != "variable_declarator":
        return None
    name = parent.child_by_field_name("name")
    if parent.child_by_field_name("value") != node or name is None or name.type != "identifier":
        return None
    return _text(name)


_SCOPES: Final = frozenset(
    {
        "program",
        "function_declaration",
        "function_expression",
        "function",
        "arrow_function",
        "method_definition",
        "generator_function",
        "generator_function_declaration",
    }
)


def _scope_node(node: ts.Node) -> ts.Node | None:
    """The function (or file) `node` is in."""
    parent = node.parent
    while parent is not None and parent.type not in _SCOPES:
        parent = parent.parent
    return parent


def _scope(node: ts.Node) -> tuple[int, int]:
    scope = _scope_node(node)
    return (scope.start_byte, scope.end_byte) if scope is not None else (0, 0)


_FLOWS_ON: Final = frozenset({"||", "&&", "??"})
_INVOKERS: Final = frozenset({"call", "apply", "bind"})
_TESTS: Final = frozenset(
    {
        "if_statement",
        "while_statement",
        "do_statement",
        "for_statement",
        "expression_statement",
        "unary_expression",
        "binary_expression",
    }
)


def _used_as_function(node: ts.Node) -> bool:
    """`node` is called, stored, passed or returned; not read from (`c.name`, `c.prototype`),
    compared, tested (`f instanceof (async () => {}).constructor`, `typeof c`, `c ? ... :`) or
    left unused. Its value flows on through parentheses, `||`, `&&`, `??` and a ternary's
    branches."""
    child, parent = node, node.parent
    while parent is not None and (
        parent.type == "parenthesized_expression"
        or (
            parent.type == "binary_expression"
            and _text(parent.child_by_field_name("operator")) in _FLOWS_ON
        )
        or (
            parent.type == "ternary_expression" and parent.child_by_field_name("condition") != child
        )
    ):
        child, parent = parent, parent.parent
    if parent is None:
        return True
    if parent.type == "member_expression" and parent.child_by_field_name("object") == child:
        return _text(parent.child_by_field_name("property")) in _INVOKERS
    if parent.type == "subscript_expression" and parent.child_by_field_name("object") == child:
        return fold_string(parent.child_by_field_name("index")) in _INVOKERS
    return parent.type not in _TESTS and parent.type != "ternary_expression"


_IDENTIFIER: Final = re.compile(r"[\w$]+")
_REFERENCE_TYPES: Final = frozenset({"identifier", "shorthand_property_identifier"})


MAX_REFERENCES: Final = 1000  # references of one variable examined (`_function_uses`)


def _function_uses(node: ts.Node, content: bytes) -> list[ts.Node]:
    """Where `node` is used as a function (`_used_as_function`): `node` itself, or for
    `const c = <node>` the references to `c` in its scope that are (echarts keeps
    `function () {}.constructor` only to read its `.prototype`). References are found by
    searching the scope's text for the name (a query over every identifier of a 7 MB bundle
    took 0.4 s); at most MAX_REFERENCES are examined, and the search stops at a use that is
    given Node's loader (a minified bundle can name thousands of things `t`).

    Since extractor v12 (step 4 W13g) a `let` or `const` is looked for only in its block, and a
    reference is skipped where it names something else: another declaration's name, or a
    variable of a nested function, block or `catch` that declares the same name
    (`_shadowed`)."""
    name = _declared_name(node)
    scope = _scope_node(node)
    if name is None or scope is None:
        return [node] if _used_as_function(node) else []
    if not _IDENTIFIER.fullmatch(name):
        return [node]
    word = re.compile(rb"(?<![\w$])" + re.escape(name.encode()) + rb"(?![\w$])")
    declaration = node.parent.parent if node.parent else None
    block = (
        declaration.parent
        if declaration is not None
        and declaration.type == "lexical_declaration"
        and declaration.parent is not None
        else scope
    )
    sites = []
    for count, found in enumerate(word.finditer(content, block.start_byte, block.end_byte)):
        if count >= MAX_REFERENCES:
            break
        ref = block.descendant_for_byte_range(found.start(), found.end())
        if (
            ref is not None
            and ref.type in _REFERENCE_TYPES
            and not _declarator_name(ref)
            and not _shadowed(ref, name, block)
            and _used_as_function(ref)
        ):
            sites.append(ref)
            if _given_loader_names(ref):
                break
    return sites


_BINDING_TYPES: Final = frozenset(
    {"identifier", "shorthand_property_identifier_pattern", "shorthand_property_identifier"}
)


def _declares(function: ts.Node, name: str) -> bool:
    """Whether `function` declares `name` itself: as a parameter (also inside a destructuring
    pattern or a default), or with `var` anywhere in its own body (not a nested function's),
    `for (var name ...)` too. Since extractor v20 a `let`, `const` or `class` counts only for
    its own block (`_block_declares`): v12-v19 counted one in any nested block function-wide,
    so a dead `if (0) { let F; }` hid every call of an outer `F` in the function."""
    parameters = function.child_by_field_name("parameters") or function.child_by_field_name(
        "parameter"
    )
    stack = [parameters] if parameters is not None else []
    while stack:
        node = stack.pop()
        if node.type in _BINDING_TYPES and _text(node) == name:
            parent = node.parent
            # `{ a: n }` binds `n`, not `a`; `x = default` binds `x` only.
            if parent is not None and parent.type == "pair_pattern":
                if parent.child_by_field_name("value") == node:
                    return True
            elif parent is not None and parent.type == "assignment_pattern":
                if parent.child_by_field_name("left") == node:
                    return True
            else:
                return True
        if node.type not in _SCOPES:
            stack.extend(node.named_children)
    body = function.child_by_field_name("body")
    stack = [body] if body is not None else []
    while stack:
        node = stack.pop()
        if node.type == "variable_declarator" and (
            node.parent is not None and node.parent.type == "variable_declaration"
        ):
            declared = node.child_by_field_name("name")
            if declared is not None and declared.type == "identifier" and _text(declared) == name:
                return True
        if node.type == "for_in_statement" and _for_in_binds(node, name, ("var",)):
            return True
        stack.extend(c for c in node.named_children if c.type not in _SCOPES)
    return False


def _declarator_name(ref: ts.Node) -> bool:
    """`ref` is the name a declaration declares (`let n = ...`), not a use of it."""
    parent = ref.parent
    return parent is not None and (
        (parent.type == "variable_declarator" and parent.child_by_field_name("name") == ref)
        or (parent.type == "catch_clause" and parent.child_by_field_name("parameter") == ref)
    )


# The nodes a `let`, `const` or `class` names a variable of (`_block_declares`).
_BLOCKS: Final = frozenset({"statement_block", "switch_body", "for_statement", "for_in_statement"})


def _for_in_binds(loop: ts.Node, name: str, kinds: tuple[str, ...]) -> bool:
    """`for (<kind> name of/in ...)`, with `<kind>` one of `kinds`."""
    kind, left = loop.child_by_field_name("kind"), loop.child_by_field_name("left")
    return kind is not None and _text(kind) in kinds and left is not None and _text(left) == name


def _block_declares(block: ts.Node, name: str) -> bool:
    """`block` declares `name` with a `let`, `const` or `class` of its own: a statement of a
    `{ ... }` or of a `switch`'s cases, or a `for` loop's own `let`/`const` (`for (let i ...)`,
    `for (const k of ...)`). `class` and the loops since extractor v20."""
    if block.type == "for_in_statement":
        return _for_in_binds(block, name, ("let", "const"))
    if block.type == "for_statement":
        statements = [block.child_by_field_name("initializer")]
    elif block.type == "switch_body":
        statements = [
            s for case in block.named_children for s in case.children_by_field_name("body")
        ]
    else:
        statements = list(block.named_children)
    for statement in statements:
        if statement is None:
            continue
        if statement.type == "lexical_declaration":
            for declarator in statement.named_children:
                declared = declarator.child_by_field_name("name")
                if declared is not None and _text(declared) == name:
                    return True
        elif statement.type == "class_declaration":
            declared = statement.child_by_field_name("name")
            if declared is not None and _text(declared) == name:
                return True
    return False


def _shadowed(ref: ts.Node, name: str, scope: ts.Node) -> bool:
    """Whether `ref` (a reference to `name` inside `scope`) names another variable: one of a
    nested function that declares `name` itself (a parameter or a `var`, `_declares`), of a
    nested block's own `let`, `const` or `class` (`_block_declares`), or a nested
    `catch (name)`."""
    node = ref.parent
    while node is not None and node != scope:
        if node.type in _SCOPES and _declares(node, name):
            return True
        if node.type in _BLOCKS and _block_declares(node, name):
            return True
        if node.type == "catch_clause":
            parameter = node.child_by_field_name("parameter")
            if parameter is not None and _text(parameter) == name:
                return True
        node = node.parent
    return False


def _given_loader_names(site: ts.Node) -> bool:
    """`site` is called or `new`ed with `"require"`, `"process"` or `"module"` among its
    arguments: a function built with Node's loader as a parameter."""
    child, parent = site, site.parent
    while parent is not None and parent.type == "parenthesized_expression":
        child, parent = parent, parent.parent
    if parent is None or parent.type not in ("call_expression", "new_expression"):
        return False
    field = "function" if parent.type == "call_expression" else "constructor"
    arguments = parent.child_by_field_name("arguments")
    if parent.child_by_field_name(field) != child or arguments is None:
        return False
    return any(fold_string(a) in LOADER_NAMES for a in arguments.named_children)


def _prototype_of_function(node: ts.Node) -> bool:
    """`Object.getPrototypeOf(<function>)` or `Reflect.getPrototypeOf(<function>)`."""
    if node.type != "call_expression":
        return False
    callee = node.child_by_field_name("function")
    if callee is None or _text(callee) not in ("Object.getPrototypeOf", "Reflect.getPrototypeOf"):
        return False
    arguments = node.child_by_field_name("arguments")
    args = [c for c in arguments.named_children if c.type != "comment"] if arguments else []
    return bool(args) and (_unparenthesized(args[0]) or args[0]).type in _FUNCTION_LITERALS


def _called_with_constant_code(node: ts.Node) -> bool:
    parent = node.parent
    if parent is None or parent.type not in ("call_expression", "new_expression"):
        return False
    field = "function" if parent.type == "call_expression" else "constructor"
    return parent.child_by_field_name(field) == node and _constant_code(parent)


def _member(
    match: dict[str, list[ts.Node]], folder: Folder, loads: list[tuple[str, ts.Node]]
) -> Found:
    obj, node = _text(match["obj"][0]), match["member"][0]
    key = _text(match["prop"][0]) if "prop" in match else folder.value(match["key"][0])
    if key is None:
        return
    if obj in GLOBAL_OBJECTS and key in GLOBAL_CALLS:
        yield GLOBAL_CALLS[key], f"{obj}[{key}]", node  # e.g. global["eval"]
    elif obj == "process":
        yield from _process_member(key, node, folder, loads, 0)
    elif (obj, key) == ("Reflect", "get"):
        yield from _indirect(key, node, folder)
    elif obj in NODE_GLOBALS or obj == "module":
        # `globalThis.process.env`, `global["req" + "uire"]("fs")`, `module.require("fs")`
        what = reached("global" if obj in NODE_GLOBALS else "module", key)
        if what is not None:
            yield from _reached_uses(node, what, folder, loads, 1)


def _process_member(
    key: str, node: ts.Node, folder: Folder, loads: list[tuple[str, ts.Node]], depth: int
) -> Found:
    """The uses of `process`'s property `key`, read at `node` (`process.env`,
    `process["binding"]`, an alias's `p.getBuiltinModule(...)`)."""
    if key in PROCESS_NATIVE:
        yield Capability.NATIVE, f"process.{key}", node
    elif key == "env" and _whole_env(node):
        yield Capability.ENV_ALL, "process.env", node
    elif key == "getBuiltinModule":
        yield from _indirect(key, node, folder)
    elif (what := reached("process", key)) is not None:
        yield from _reached_uses(node, what, folder, loads, depth + 1)


def _reached_uses(
    value: ts.Node, what: str, folder: Folder, loads: list[tuple[str, ts.Node]], depth: int
) -> Found:
    """The uses of `value`, an expression that is Node's `what` (`lang.fold.Folder.canonical`):
    a call when it is `require`, a property read otherwise (`p.env`, `g["eval"]`,
    `g.process.env`). Step 4 W5: what `const p = process` and `globalThis["process"]` lead to,
    read as the plain names are."""
    if depth > MAX_FOLD_DEPTH:
        return
    child, parent = value, value.parent
    while parent is not None and parent.type == "parenthesized_expression":
        child, parent = parent, parent.parent
    if parent is None:
        return
    if parent.type == "call_expression" and parent.child_by_field_name("function") == child:
        if what == "require":
            arguments = parent.child_by_field_name("arguments")
            given = (
                [c for c in arguments.named_children if c.type != "comment"] if arguments else []
            )
            specifier = folder.value(given[0]) if given else None
            if specifier is not None:
                loads.append((specifier, parent))
            elif given and (local := _dirname_path(given[0], folder)) is not None:
                loads.append((local, parent))
            yield from _loaded("require", parent, specifier)
        return
    if (
        parent.type not in ("member_expression", "subscript_expression")
        or parent.child_by_field_name("object") != child
    ):
        return
    key = folder.key(parent)
    if key is None:
        return
    if what in ("global", "window") and key in GLOBAL_CALLS:
        yield GLOBAL_CALLS[key], f"{'globalThis' if what == 'global' else what}[{key}]", parent
    elif what == "process":
        yield from _process_member(key, parent, folder, loads, depth)
    elif (next_what := reached(what, key)) is not None:
        yield from _reached_uses(parent, next_what, folder, loads, depth + 1)


def _indirect(key: str, member: ts.Node, folder: Folder) -> Found:
    """`process.getBuiltinModule(x)`, which is `require(x)` for Node's own modules, and
    `Reflect.get(process, "env")`, which is `process.env`."""
    call = member.parent
    if (
        call is None
        or call.type != "call_expression"
        or call.child_by_field_name("function") != member
    ):
        return
    arguments = call.child_by_field_name("arguments")
    args = [c for c in arguments.named_children if c.type != "comment"] if arguments else []
    if key == "getBuiltinModule":
        specifier = folder.value(args[0]) if args else None
        if specifier is None:
            yield Capability.DYNAMIC_REQUIRE, "process.getBuiltinModule(<computed>)", call
        elif (capability := module_capability(specifier)) is not None:
            yield capability, specifier, call
    elif (
        len(args) >= 2
        and folder.canonical(args[0]) == "process"
        and folder.value(args[1]) == "env"
        and _whole_env(call)
    ):
        yield Capability.ENV_ALL, "Reflect.get(process, 'env')", call


def _aliases(
    declarators: list[dict[str, list[ts.Node]]],
    content: bytes,
    folder: Folder,
    loads: list[tuple[str, ts.Node]],
) -> list[tuple[Capability, str, ts.Node]]:
    """Uses through `const` names for Node's objects (step 4 W5): `const p = process` then
    `p.env`, `const r = require` then `r("child_process")`, `const g = globalThis` then
    `g["eval"]`, and names for those names. A reference counts only where the name resolves
    to that `const` (`Folder.binding`); at most MAX_REFERENCES are examined per name."""
    candidates = []
    for match in declarators:
        declaration = match["declarator"][0].parent
        if declaration is not None:
            candidates.append((match["alias_name"][0], match["alias_value"][0], declaration))
    known = set(CANONICAL_NAMES | NODE_GLOBALS | BROWSER_GLOBALS) | {"createRequire"}
    out: list[tuple[Capability, str, ts.Node]] = []
    aliases: dict[int, tuple[ts.Node, ts.Node, ts.Node, str]] = {}
    for _ in range(MAX_FOLD_DEPTH):
        grew = False
        for name, value, declaration in candidates:
            if name.start_byte in aliases or _root_name(value) not in known:
                continue
            what = folder.canonical(value)
            if what is not None:
                aliases[name.start_byte] = (name, value, declaration, what)
                known.add(_text(name))
                grew = True
        if not grew:
            break
    scoped: list[tuple[ts.Node, ts.Node, ts.Node, str]] = []
    for start in sorted(aliases):
        name, value, declaration, what = aliases[start]
        scope = declaration.parent
        if scope is not None and scope.type == "export_statement":
            scope = scope.parent
        if scope is not None and _IDENTIFIER.fullmatch(_text(name)):
            scoped.append((name, value, scope, what))
    references = _references({_text(n): s for n, _, s, _ in scoped}, scoped, content)
    for name, value, scope, what in scoped:
        refs = references.get(_text(name), [])
        first = bisect.bisect_left(refs, scope.start_byte, key=lambda r: r.start_byte)
        for count, ref in enumerate(refs[first:]):
            if count >= MAX_REFERENCES or ref.start_byte >= scope.end_byte:
                break
            if ref.start_byte == name.start_byte:
                continue
            bound = folder.binding(ref)
            if bound is not None and bound.start_byte == value.start_byte:
                out.extend(_reached_uses(ref, what, folder, loads, 1))
    return out


MAX_ALIAS_SCANS: Final = 32  # distinct alias names searched for by text; more: one tree walk


def _references(
    names: dict[str, ts.Node],
    scoped: list[tuple[ts.Node, ts.Node, ts.Node, str]],
    content: bytes,
) -> dict[str, list[ts.Node]]:
    """The identifiers named as one of the aliases, by name, in source order, within the span
    of their scopes. Each name's text is searched for once however many aliases have it; with
    more than `MAX_ALIAS_SCANS` names the tree is walked once instead (review of #6, R6-5: one
    search of the whole file per `const pN = process` was aliases x file size: 8,000 aliases,
    167 KB, took 9.8 s)."""
    out: dict[str, list[ts.Node]] = {}
    if not scoped:
        return out
    low = min(scope.start_byte for _, _, scope, _ in scoped)
    high = max(scope.end_byte for _, _, scope, _ in scoped)
    if len(names) <= MAX_ALIAS_SCANS:
        for text, scope in names.items():
            word = re.compile(rb"(?<![\w$])" + re.escape(text.encode()) + rb"(?![\w$])")
            root = scope
            while root.parent is not None:
                root = root.parent
            found = out.setdefault(text, [])
            for match in word.finditer(content, low, high):
                ref = root.descendant_for_byte_range(match.start(), match.end())
                if ref is not None and ref.type == "identifier" and _text(ref) == text:
                    found.append(ref)
        return out
    root = scoped[0][2]
    while root.parent is not None:
        root = root.parent
    stack = [root]
    while stack:
        node = stack.pop()
        if node.end_byte <= low or node.start_byte >= high:
            continue
        if node.type == "identifier":
            text = _text(node)
            if text in names:
                out.setdefault(text, []).append(node)
            continue
        stack.extend(reversed(node.children))
    return out


def _root_name(node: ts.Node) -> str:
    """The name an expression starts from: `a` for `a`, `a.b["c"]`, `a(x)`, `(a)`."""
    current: ts.Node | None = node
    for _ in range(MAX_FOLD_DEPTH * 4):
        current = unparenthesized(current)
        if current is None:
            return ""
        if current.type == "identifier":
            return _text(current)
        field = "function" if current.type == "call_expression" else "object"
        if current.type not in ("member_expression", "subscript_expression", "call_expression"):
            return ""
        current = current.child_by_field_name(field)
    return ""


def _folded_strings(
    folds: list[dict[str, list[ts.Node]]],
    content: bytes,
    folder: Folder,
    root: ts.Node,
    language: str,
) -> tuple[tuple[FoldedString, ...], bool]:
    """The strings the file builds that exist only after folding (step 4 W5): outermost
    first, each fold grown through the `+` around it while that still folds. A lone string
    or template counts only with an escape that hides an ordinary character (`\\x63`, not
    `\\n`); anything else counts when some of its value is outside one literal
    (`Fold.hidden`)."""
    constants = {_text(m["const_name"][0]) for m in folds if "const_name" in m}
    nodes = {}
    for match in folds:
        if "plus" in match:
            node = match["plus"][0]
            right = node.child_by_field_name("right")
            if right is None or right.type not in ("string", "template_string"):
                continue
            if _text(node.child_by_field_name("operator")) != "+":
                continue
        elif "fold" in match:
            node = match["fold"][0]
        elif "fold_pair" in match and constants:
            node = match["fold_pair"][0]
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if _text(left) not in constants and _text(right) not in constants:
                continue
        else:
            continue
        nodes[(node.start_byte, -node.end_byte)] = node
    for node in _given_lists(
        {_text(m["list_name"][0]) for m in folds if "list_name" in m}, root, language
    ):
        nodes[(node.start_byte, -node.end_byte)] = node
    out: dict[str, FoldedString] = {}
    hosts: frozenset[str] | None = None  # the names given as a request's host, once asked
    excerpts: list[FoldedString] = []
    seen: set[str] = set()
    total = 0
    capped = False
    covered = -1
    done: set[tuple[int, int]] = set()
    keys = sorted(nodes)
    if len(keys) > MAX_FOLD_ROOTS:  # a payload is often appended: try both ends
        keys = keys[: MAX_FOLD_ROOTS // 2] + keys[-(MAX_FOLD_ROOTS // 2) :]
    for key in keys:
        node = nodes[key]
        if node.start_byte < covered or (node.start_byte, node.end_byte) in done:
            continue
        lone = node.type in ("string", "template_string") and not any(
            c.type == "template_substitution" for c in node.named_children
        )
        if lone and not has_hiding_escape(node):
            continue
        folded = folder.fold(node)
        top = node
        if folded is None:
            # A `+` chain that doesn't fold: its inner roots (the chain's prefixes, which
            # start at the same byte) are settled here at once, by its longest prefix that
            # folds, not tried one by one (each try is as long as the chain).
            prefix = _folding_prefix(node, folder, done)
            if prefix is None:
                continue
            top, folded = prefix
        top, folded = _grown(top, folded, folder)
        covered = top.end_byte
        if not ((lone and top is node) or folded.hidden) or folded.value in seen:
            continue
        seen.add(folded.value)
        read = 0  # how much of the value the kept item holds
        cut = min(len(folded.value), MAX_FOLDED_CHARS)
        if len(out) < MAX_FOLDED_STRINGS and total + cut <= MAX_FOLDED_TOTAL:
            kept = _folded_string(folded, top, content)
            if folded.coded and _HOST_NAME.fullmatch(folded.value):
                hosts = _host_names(root, language) if hosts is None else hosts
                kept = kept.model_copy(update={"host": _is_host(top, hosts)})
            out[folded.value] = kept
            total += cut
            read = cut
        if read < len(folded.value) and not capped:
            for start, end in _anchor_windows(folded.value, read, coded=bool(folded.coded)):
                if len(excerpts) >= MAX_FOLDED_EXCERPTS:
                    capped = True
                    break
                excerpts.append(_folded_string(folded, top, content, (start, end)))
    return (*out.values(), *excerpts), capped


def _given_lists(lists: set[str], root: ts.Node, language: str) -> list[ts.Node]:
    """The calls `d(A)` of a name with one of `lists` (a `const` holding numbers)."""
    if not lists:
        return []
    matches = cursor(_small_query(language, _GIVEN_QUERY)).matches(root)
    return [m["call"][0] for _, m in matches if _text(m["given"][0]) in lists]


def _host_names(root: ts.Node, language: str) -> frozenset[str]:
    """The names the file gives as a `host` or `hostname`: `{ hostname: h }`, `o.host = h`, `{
    hostname }`."""
    matches = cursor(_small_query(language, _HOST_QUERY)).matches(root)
    return frozenset(
        _text(m["name"][0]) for _, m in matches if _text(m["key"][0]).strip("\"'") in _HOST_KEYS
    )


def _is_host(node: ts.Node, names: frozenset[str]) -> bool:
    """Whether the value of `node` is given as a `host` or `hostname`, itself or by a name of
    `names`."""
    parent = node.parent
    while parent is not None and parent.type == "parenthesized_expression":
        node, parent = parent, parent.parent
    if parent is None:
        return False
    if parent.type == "pair":
        return _text(parent.child_by_field_name("key")).strip("\"'") in _HOST_KEYS
    held = parent.child_by_field_name("left" if parent.type == "assignment_expression" else "name")
    if held is None:
        return False
    if held.type == "member_expression":
        return _text(held.child_by_field_name("property")) in _HOST_KEYS
    return held.type == "identifier" and _text(held) in names


def _anchor_windows(value: str, read: int, *, coded: bool = False) -> list[tuple[int, int]]:
    """The parts of `value` past its first `read` characters (less a margin, so a word cut
    there is whole) around each `INDICATOR_ANCHORS` word (`coded`: `CODED_ANCHORS`, any URL),
    `EXCERPT_RADIUS` either side, merged where they overlap."""
    windows: list[tuple[int, int]] = []
    anchors = CODED_ANCHORS if coded else INDICATOR_ANCHORS
    for match in anchors.finditer(value, max(0, read - 64)):
        start = max(0, match.start() - EXCERPT_RADIUS)
        end = min(len(value), match.end() + EXCERPT_RADIUS)
        if windows and start <= windows[-1][1]:
            windows[-1] = (windows[-1][0], max(windows[-1][1], end))
        else:
            windows.append((start, end))
        if len(windows) > MAX_FOLDED_EXCERPTS:
            break
    return windows


def _folding_prefix(
    node: ts.Node, folder: Folder, done: set[tuple[int, int]]
) -> tuple[ts.Node, Fold] | None:
    """The longest prefix of the `+` chain `node` (a node of its left spine, with at least
    two terms) that folds, and its fold; None when none does. Every node of the spine is
    added to `done`."""
    spine: list[ts.Node] = []
    current: ts.Node | None = node
    while (
        current is not None
        and current.type == "binary_expression"
        and _text(current.child_by_field_name("operator")) == "+"
    ):
        spine.append(current)
        done.add((current.start_byte, current.end_byte))
        current = unparenthesized(current.child_by_field_name("left"))
    if not spine:
        return None
    parts, _ = folder.plus_parts(plus_terms(node), 0)
    if len(parts) < 2:
        return None
    top = spine[len(spine) - (len(parts) - 1)]
    return top, concat(parts)


def _grown(top: ts.Node, folded: Fold, folder: Folder) -> tuple[ts.Node, Fold]:
    """A fold grown through the `+` around it while that still folds, one operand at a time,
    joined once at the end (refolding each bigger `+` whole would be quadratic). The parents
    come from the query (`Folder.note_plus`): a tree-sitter node's `parent` is a walk from
    the root, so climbing a long chain with it is quadratic too."""
    before: list[Fold] = []
    after: list[Fold] = []
    length = len(folded.value)
    while (parent := folder.plus_parent(top)) is not None:
        right = parent.child_by_field_name("right")
        if right is not None and top.start_byte >= right.start_byte:  # `x + top`
            parts, whole = folder.plus_parts(
                plus_terms(unparenthesized(parent.child_by_field_name("left")) or parent),
                0,
                length=length,
            )
            if not whole or not parts:
                break
            before = parts + before
        else:  # `top + x`
            parts, whole = folder.plus_parts(
                [right] if right is not None else [], 0, after=True, length=length
            )
            if not whole or not parts:
                break
            after += parts
        length += sum(len(part.value) for part in parts)
        top = parent
    if before or after:
        folded = concat([*before, folded, *after])
    return top, folded


def _folded_string(
    folded: Fold, node: ts.Node, content: bytes, window: tuple[int, int] | None = None
) -> FoldedString:
    """The folded string kept: its value cut at MAX_FOLDED_CHARS, or the excerpt `window` of
    it, with the verbatim spans inside it and the source text around `node`."""
    low, high = window if window is not None else (0, min(len(folded.value), MAX_FOLDED_CHARS))
    return FoldedString(
        value=folded.value[low:high],
        line=node.start_point.row + 1,
        snippet=_snippet(content, node),
        verbatim=tuple(
            (max(start, low) - low, min(end, high) - low)
            for start, end in folded.verbatim
            if start < high and end > low
        ),
        coded=cut_spans(folded.coded, low, high),
        before=content[max(0, node.start_byte - CONTEXT_CHARS) : node.start_byte].decode(
            "utf-8", errors="replace"
        ),
        after=content[node.end_byte : node.end_byte + CONTEXT_CHARS].decode(
            "utf-8", errors="replace"
        ),
        offset=low,
    )


def _whole_env(node: ts.Node) -> bool:
    """`process.env` used as a value, not just to read one variable (`process.env.X`,
    `process.env["X"]`) or to set one (`process.env.X = ...` also starts with a member)."""
    parent = node.parent
    if parent is None:
        return False
    if parent.type in ("member_expression", "subscript_expression"):
        return parent.child_by_field_name("object") != node
    if parent.type == "assignment_expression" and parent.child_by_field_name("left") == node:
        return False
    pattern = parent.child_by_field_name("name" if parent.type == "variable_declarator" else "left")
    if pattern is not None and pattern.type == "object_pattern":
        # `const {HOME} = process.env` reads named variables; `{...all}` takes the rest.
        return any(c.type == "rest_pattern" for c in pattern.named_children)
    return parent.type not in ("binary_expression", "unary_expression")


# Calls whose string arguments are only printed: changing their text changes no behaviour.
PRINTING_CALLS: Final = frozenset(
    {
        "console.log",
        "console.info",
        "console.warn",
        "console.error",
        "console.debug",
        "process.stdout.write",
        "process.stderr.write",
    }
)
# What may stand between a string's text and the printing call's argument list.
_PRINTED_PATH: Final = frozenset(
    {"string", "template_string", "binary_expression", "parenthesized_expression", "arguments"}
)


def mask_printed_text(content: bytes, language: str) -> bytes | None:
    """`content` with the text of every string it only prints (`PRINTING_CALLS`) replaced by a
    NUL byte, everything else as it is; None if it doesn't parse without errors. Two versions
    with equal results differ only in the messages they print. A string counts when it is an
    argument of the call itself, or a `+` or parenthesis of such: `console.log("a" + b)`, not
    `console.log(f("a"))` or `console.log(c ? "a" : "b")`; a template's `${...}` is code."""
    if len(content) > MAX_SOURCE_BYTES:
        return None
    parser, _ = _parser(language)
    root = parsed(parser, content).root_node
    if root.has_error:
        return None
    spans = [
        (node.start_byte, node.end_byte)
        for node, inside in _walk_messages(root, _printing_call)
        if inside and node.type in ("string_fragment", "escape_sequence")
    ]
    out = bytearray()
    position = 0
    for start, end in sorted(spans):
        out += content[position:start] + b"\x00"
        position = end
    return bytes(out + content[position:])


def mask_literals(content: bytes, language: str) -> bytes | None:
    """`content` with the text of every string literal, the text of every template literal
    (its `${...}` is code and kept, itself masked) and every comment replaced by one NUL byte
    each; None if it doesn't parse without errors or is over `MAX_SOURCE_BYTES`. Two versions
    with equal results run the same code but for the text of their literals (step 4 M2,
    decision 0044: `mtsso-token-exchange@3.4.0`'s install beacon changed only the version in
    its URL)."""
    if len(content) > MAX_SOURCE_BYTES:
        return None
    parser, _ = _parser(language)
    root = parsed(parser, content).root_node
    if root.has_error:
        return None
    spans: list[tuple[int, int]] = []
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "comment":
            spans.append((node.start_byte, node.end_byte))
        elif node.type == "string":
            spans.append((node.start_byte + 1, max(node.start_byte + 1, node.end_byte - 1)))
        elif node.type == "template_string":
            start = node.start_byte + 1
            for child in node.children:
                if child.type == "template_substitution":
                    spans.append((start, child.start_byte))
                    stack.append(child)
                    start = child.end_byte
            spans.append((start, max(start, node.end_byte - 1)))
        else:
            stack.extend(node.children)
    out = bytearray()
    position = 0
    for start, end in sorted(spans):
        out += content[position:start] + b"\x00"
        position = end
    return bytes(out + content[position:])


# Besides `PRINTING_CALLS`: the methods loggers and spinners print through (`log.warn(...)`,
# `spinner.fail(...)`, `p.note(...)`), and the errors a message is thrown in. Never `write`:
# a stream's `write` may write a file.
MESSAGE_METHODS: Final = frozenset(
    {"log", "info", "warn", "warning", "error", "debug", "trace", "fail", "succeed", "note"}
)
MESSAGE_ERRORS: Final = frozenset({"Error", "TypeError", "RangeError"})


def mask_comments_and_messages(content: bytes, language: str) -> bytes:
    """`content` with every comment, and the text of every string that is only a message for a
    person, blanked: each byte becomes a space, newlines stay, so offsets and line numbers are
    those of `content`. A message is a string argument of a printing call (`PRINTING_CALLS`), of
    a logging method of any object (`MESSAGE_METHODS`) or of a new error (`MESSAGE_ERRORS`),
    directly or through `+` and parentheses, as in `mask_printed_text`. A file with parse
    errors is still masked where the parse is sure; one over `MAX_SOURCE_BYTES` is returned
    as it is."""
    if len(content) > MAX_SOURCE_BYTES:
        return content
    parser, _ = _parser(language)
    root = parsed(parser, content).root_node
    spans: list[tuple[int, int]] = []
    for _, match in cursor(_message_query(language)).matches(root):
        if "comment" in match:
            spans.extend((n.start_byte, n.end_byte) for n in match["comment"])
        elif _message_call(match["call"][0]):
            spans.extend(_message_text(match["arguments"][0]))
    out = bytearray(content)
    for start, end in spans:
        out[start:end] = _NOT_NEWLINE.sub(b" ", content[start:end])
    return bytes(out)


_NOT_NEWLINE: Final = re.compile(rb"[^\n]")


@cache
def _message_query(language: str) -> ts.Query:
    return ts.Query(
        _language(language)[0],
        "(comment) @comment\n"
        "(call_expression (arguments) @arguments) @call\n"
        "(new_expression (arguments) @arguments) @call",
    )


def _message_text(arguments: ts.Node) -> Iterator[tuple[int, int]]:
    """The spans of a message's text in the `arguments` of the call that takes it, as
    `_walk_messages` finds them, without a walk of the whole file (2026-12-30: 0.2 to 0.6 s of
    a 2 MB bundle's analysis)."""
    stack = [arguments]
    while stack:
        for child in stack.pop().children:
            kind = child.type
            if kind in ("string_fragment", "escape_sequence"):
                yield child.start_byte, child.end_byte
            elif kind != "arguments" and kind in _PRINTED_PATH and _plus_only(child):
                stack.append(child)  # `arguments`: its own call says whether it is a message


def _walk_messages(
    root: ts.Node, takes_message: Callable[[ts.Node], bool]
) -> Iterator[tuple[ts.Node, bool]]:
    """Every node under `root`, with whether it is a message's text: inside the `arguments` of
    a call `takes_message` accepts, through strings, templates, parentheses and `+` only
    (`console.log("a" + b)`, not `console.log(f("a"))` or `console.log(c ? "a" : "b")`; a
    template's `${...}` is code). Top-down: a string climbing to its call through
    tree-sitter's `parent` (a walk from the root each time) was quadratic on a long `+`."""
    stack: list[tuple[ts.Node, bool]] = [(root, False)]
    while stack:
        node, inside = stack.pop()
        yield node, inside
        for child in node.children:
            if child.type == "arguments":
                stack.append((child, takes_message(node)))
            elif inside and child.type in _PRINTED_PATH and _plus_only(child):
                stack.append((child, True))
            else:
                stack.append(
                    (child, inside and child.type in ("string_fragment", "escape_sequence"))
                )


def _plus_only(node: ts.Node) -> bool:
    return node.type != "binary_expression" or _text(node.child_by_field_name("operator")) == "+"


def _printing_call(node: ts.Node) -> bool:
    """A call whose arguments are printed (`PRINTING_CALLS`)."""
    return node.type == "call_expression" and (
        _text(node.child_by_field_name("function")) in PRINTING_CALLS
    )


def _message_call(node: ts.Node) -> bool:
    """A call or `new` whose arguments are messages: a printing call, a logging method of any
    object (`MESSAGE_METHODS`) or a new error (`MESSAGE_ERRORS`)."""
    if node.type == "new_expression":
        return _text(node.child_by_field_name("constructor")) in MESSAGE_ERRORS
    if node.type != "call_expression":
        return False
    function = node.child_by_field_name("function")
    if _text(function) in PRINTING_CALLS:
        return True
    return (
        function is not None
        and function.type == "member_expression"
        and _text(function.child_by_field_name("property")) in MESSAGE_METHODS
    )


_TEXT_NODES: Final = frozenset({"string", "template_string", "comment", "regex"})

# `shown_not_run` (2026-11-10, `npm.install-persistence` v2): calls that run what they are given,
# so a string passed to one (even through a printing call) is a command; and the containers a
# string sits in as data.
_RUNS: Final = re.compile(r"^(?:exec\w*|spawn\w*|execa\w*|fork|run\w*|sh|shell|\$)$")
_SHOWN_CALLS: Final = frozenset({"warn", "log", "info", "error", "print", "note", "hint"})
_DATA_PARENTS: Final = frozenset({"pair", "array", "return_statement", "arrow_function"})
_STATEMENT_PARENTS: Final = frozenset(
    {
        "variable_declarator",
        "assignment_expression",
        "augmented_assignment_expression",
        "expression_statement",
        "statement_block",
        "program",
        "lexical_declaration",
        "variable_declaration",
        "if_statement",
        "switch_case",
    }
)


def network_at_load(content: bytes, language: str) -> bool:
    """Whether loading (or running) the file reaches the network: a network call
    (`lang.at_load.network_calls`) or a command (`lang.at_load.commands`) that runs at load
    (step 4 W13f). A file too large to parse, or nested deeper than the queries follow
    (`too_deep`, fix loop F3, U9-1: it was read as the stand-in tree, so no call), counts as
    one that does."""
    if len(content) > MAX_SOURCE_BYTES:
        return True  # not parsed: as if it did
    parser, _ = _parser(language)
    tree = parser.parse(content)
    if too_deep(tree.root_node):
        return True  # not read: as if it did
    root = tree.root_node
    lang = _language(language)[0]
    if next(network_calls(root, lang), None) is not None:
        return True
    return any(not text or _NETWORK_COMMAND.search(text) for text, _ in commands(root, lang))


# A command that reaches the network (`network_at_load`); a command whose text can't be read
# (`""`) counts too.
_NETWORK_COMMAND: Final = re.compile(
    r"\b(?:curl|wget|nslookup|dig|ping|host|nc|ncat|Invoke-WebRequest|Invoke-RestMethod|iwr"
    r"|irm)\b",
    re.IGNORECASE,
)


def in_comment(content: bytes, language: str, offset: int) -> bool:
    """Whether the byte at `offset` is inside a comment."""
    if len(content) > MAX_SOURCE_BYTES:
        return False
    parser, _ = _parser(language)
    node: ts.Node | None = parsed(parser, content).root_node.descendant_for_byte_range(
        offset, offset + 1
    )
    while node is not None:
        if node.type in ("comment", "html_comment"):
            return True
        node = node.parent
    return False


def shown_not_run(content: bytes, language: str, offset: int) -> bool:
    """Whether the string at byte `offset` is only shown or kept as data, never handed to a call
    that runs it: an argument of a printing call (`PRINTING_CALLS`, a logging method
    `MESSAGE_METHODS`, or a bare `warn`/`log`/`print`/... function), directly or through `+`,
    ternaries, templates and styling calls (`chalk.dim(...)`); or a value in an object or array
    literal (also `.push(...)`), a `return`, or an arrow function's body. Any call on the way
    named like a runner (`exec*`, `spawn*`, `execa*`, `run*`, `sh`, `shell`) makes it run; a
    string given to any other call or assigned to a variable is not shown only. Known limit: a
    table value or returned string that the code later passes to `exec` is not followed."""
    if len(content) > MAX_SOURCE_BYTES:
        return False
    node: ts.Node | None = _runner_tree(content, language).root_node.descendant_for_byte_range(
        offset, offset + 1
    )
    while node is not None and node.type not in ("string", "template_string"):
        node = node.parent
    return node is not None and _shown_from(node)


def _shown_from(node: ts.Node) -> bool:
    """`shown_not_run`'s walk from a string (or a variable's reference) up to its statement."""
    shown = False
    while node.parent is not None:
        parent = node.parent
        if parent.type == "arguments" and parent.parent is not None:
            call = parent.parent
            name = _text(call.child_by_field_name("function"))
            last = name.rsplit(".", 1)[-1]
            if _RUNS.match(last):
                return False
            if (
                name in PRINTING_CALLS
                or last in MESSAGE_METHODS
                or (name == last and last in _SHOWN_CALLS)
            ):
                shown = True
            elif last in ("push", "unshift"):
                return True
            node = call
            continue
        if (
            parent.type == "array"
            and parent.parent is not None
            and parent.parent.type == "arguments"
        ):
            node = parent  # an argument list given to a call: `execFileSync("bash", ["-c", s])`
            continue
        if parent.type in _DATA_PARENTS:
            return True
        if parent.type in _STATEMENT_PARENTS:
            return shown
        node = parent
    return shown


def shown_or_kept(content: bytes, language: str, offset: int) -> bool:
    """`shown_not_run`, also through one local variable (2026-11-12, round 9 Q3,
    `npm.install-download` v6): a string that is the value of a `const`/`let`/`var` (directly or
    through `+`, templates and ternaries), not exported, whose every reference in the file is
    itself only shown or kept as data (`shown_not_run`'s walk from the reference). A variable
    never referenced keeps its string as data. `praana@0.20.0`'s postinstall builds
    `const installer = win ? \\`irm ${URL} | iex\\` : \\`curl -fsSL ${URL} | sh\\`` and returns
    it in the lines of a notice."""
    if shown_not_run(content, language, offset):
        return True
    if len(content) > MAX_SOURCE_BYTES:
        return False
    parser, _ = _parser(language)
    root = parsed(parser, content).root_node
    node: ts.Node | None = root.descendant_for_byte_range(offset, offset + 1)
    while node is not None and node.type not in ("string", "template_string"):
        node = node.parent
    while node is not None and node.parent is not None and node.parent.type in _TO_RUNNER:
        node = node.parent
    declarator = node.parent if node is not None else None
    if (
        node is None
        or declarator is None
        or declarator.type != "variable_declarator"
        or declarator.child_by_field_name("value") != node
    ):
        return False
    name_node = declarator.child_by_field_name("name")
    declaration = declarator.parent
    if (
        name_node is None
        or name_node.type != "identifier"
        or declaration is None
        or (declaration.parent is not None and declaration.parent.type == "export_statement")
    ):
        return False
    name = _text(name_node)
    stack = [root]
    while stack:
        current = stack.pop()
        stack.extend(current.children)
        if current.type not in _REFERENCES or current == name_node or _text(current) != name:
            continue
        if current.type != "identifier":
            return False  # `{ installer }`: handed on under its own name
        if not _shown_from(current):
            return False
    return True


_REFERENCES: Final = frozenset(
    {"identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"}
)


# `handed_to_runner` (2026-11-10, round 6 R, `npm.install-download-foreign`): the expressions a
# command string may pass through on its way to a runner.
_TO_RUNNER: Final = frozenset(
    {
        "binary_expression",
        "template_string",
        "template_substitution",
        "ternary_expression",
        "parenthesized_expression",
    }
)


@lru_cache(maxsize=4)
def _runner_tree(content: bytes, language: str) -> ts.Tree:
    """`content` parsed once for all of its sites (`handed_to_runner`; review round 1 of the
    fix loop: `npm.install-download` asks per command match, and each ask parsed the file)."""
    parser, _ = _parser(language)
    return parsed(parser, content)


def handed_to_runner(content: bytes, language: str, offset: int) -> bool:
    """Whether the string at byte `offset` is handed to a call that runs it (`exec*`,
    `spawn*`, `execa*`, `run*`, `fork`, `sh`, `shell`, `$`): as an argument, in an argument
    list (`spawnSync("npx", ["-y", pkg])`), through `+`, templates and ternaries; or held in a
    variable (`const cmd = "..."`, `cmd += "..."`) that such a call is given as its first or
    second argument. Stricter than `not shown_not_run(...)`: a string kept in a variable or
    written into a file (`pkg.scripts.test = "npx vitest"`) that no runner is given is not
    run."""
    if len(content) > MAX_SOURCE_BYTES:
        return False
    node: ts.Node | None = _runner_tree(content, language).root_node.descendant_for_byte_range(
        offset, offset + 1
    )
    while node is not None and node.type not in ("string", "template_string"):
        node = node.parent
    while node is not None and node.parent is not None:
        parent = node.parent
        if parent.type == "arguments" and parent.parent is not None:
            name = _text(parent.parent.child_by_field_name("function"))
            return bool(_RUNS.match(name.rsplit(".", 1)[-1]))
        if parent.type == "array":
            if parent.parent is None or parent.parent.type != "arguments":
                return False
            node = parent
            continue
        if parent.type == "variable_declarator":
            return _variable_run(content, _text(parent.child_by_field_name("name")))
        if parent.type in ("assignment_expression", "augmented_assignment_expression"):
            return _variable_run(content, _text(parent.child_by_field_name("left")))
        if parent.type not in _TO_RUNNER:
            return False
        node = parent
    return False


def _variable_run(content: bytes, name: str) -> bool:
    """Whether a runner call takes the plain variable `name` as its first or second
    argument."""
    if not re.fullmatch(r"[\w$]+", name):
        return False
    pattern = (
        rb"(?<![\w$.])(?:exec\w*|spawn\w*|execa\w*|fork|run\w*|sh|shell|\$)\s*\(\s*"
        rb"(?:[\w$.]+\s*,\s*)?" + re.escape(name.encode()) + rb"(?![\w$])"
    )
    return re.search(pattern, content) is not None


def in_text(content: bytes, language: str, offset: int) -> bool:
    """Whether the byte at `offset` is inside a string, template, regex or comment."""
    parser, _ = _parser(language)
    node: ts.Node | None = parsed(parser, content).root_node.descendant_for_byte_range(
        offset, offset + 1
    )
    while node is not None:
        if node.type in _TEXT_NODES:
            return True
        node = node.parent
    return False


# `opt_in_parameter` and `passes_argument` (2026-11-10, `npm.install-persistence` v3): code an
# install hook reaches only when a caller switches it on. `@arifbiswas/git-pre-push@1.0.0`'s
# `installHook(cwd, isGlobal = false)` sets the global `core.hooksPath` only `if (isGlobal)`;
# its postinstall calls `installHook(targetDir)`, and only its CLI passes `true`.
_OFF: Final = frozenset({"false", "undefined", "null", "0", "void 0", "!1"})


def opt_in_parameter(content: bytes, language: str, offset: int) -> tuple[str, int] | None:
    """When the code at byte `offset` runs only inside `if (p) { ... }` (`p` alone or one of
    the `&&` terms) where `p` is a parameter of the enclosing function declared with an off
    default (`p = false`): the function's name and the parameter's position. Only the nearest
    enclosing function is looked at; a function without a name gives None."""
    if len(content) > MAX_SOURCE_BYTES:
        return None
    parser, _ = _parser(language)
    node: ts.Node | None = parsed(parser, content).root_node.descendant_for_byte_range(
        offset, offset + 1
    )
    guards: set[str] = set()
    while node is not None and node.parent is not None:
        parent = node.parent
        if parent.type == "if_statement" and parent.child_by_field_name("consequence") == node:
            guards |= _conjuncts(parent.child_by_field_name("condition"))
        if parent.type in _FUNCTIONS:
            name = _function_name(parent)
            if name is None or not guards:
                return None
            for index, parameter in enumerate(_parameters(parent)):
                if parameter in guards:
                    return name, index
            return None
        node = parent
    return None


def passes_argument(content: bytes, language: str, name: str, index: int) -> bool:
    """Whether the code calls the function `name` (`name(...)`, `x.name(...)`) with an argument
    at position `index` that may be on (anything but `false`, `undefined`, `null`, `0`; a spread
    `...args` at or before it may be), or hands `name` itself to a call (a callback is called
    with arguments the code doesn't show)."""
    parser, _ = _parser(language)
    stack = [parsed(parser, content).root_node]
    while stack:
        node = stack.pop()
        stack.extend(node.children)
        if node.type == "identifier" and _text(node) == name:
            parent = node.parent
            if parent is not None and parent.type == "arguments":
                return True
        if node.type != "call_expression":
            continue
        function = _text(node.child_by_field_name("function"))
        if function != name and not function.endswith("." + name):
            continue
        arguments = node.child_by_field_name("arguments")
        given = [c for c in arguments.named_children if c.type != "comment"] if arguments else []
        for position, argument in enumerate(given):
            if argument.type == "spread_element" and position <= index:
                return True
            if position == index and _text(argument).strip() not in _OFF:
                return True
    return False


def _conjuncts(condition: ts.Node | None) -> set[str]:
    """The plain names a condition requires: `(p)`, `(p && q)`. Iterative (a long `&&` chain
    is a deep tree)."""
    out: set[str] = set()
    stack = [condition]
    while stack:
        current = stack.pop()
        while current is not None and current.type == "parenthesized_expression":
            current = current.named_children[0] if current.named_children else None
        if current is None:
            continue
        if current.type == "identifier":
            out.add(_text(current))
        elif (
            current.type == "binary_expression"
            and _text(current.child_by_field_name("operator")) == "&&"
        ):
            stack += (current.child_by_field_name("left"), current.child_by_field_name("right"))
    return out


def _function_name(function: ts.Node) -> str | None:
    """A function's name: its own, the variable or property it is assigned to, or the key it
    is the value of."""
    if (own := function.child_by_field_name("name")) is not None:
        return _text(own).rsplit(".", 1)[-1]
    parent = function.parent
    if parent is None:
        return None
    if parent.type == "variable_declarator":
        return _text(parent.child_by_field_name("name")) or None
    if parent.type == "assignment_expression":
        return _text(parent.child_by_field_name("left")).rsplit(".", 1)[-1] or None
    if parent.type == "pair":
        return _text(parent.child_by_field_name("key")).strip("\"'`") or None
    return None


def _parameters(function: ts.Node) -> list[str | None]:
    """Per parameter, its name when it has an off default (`p = false`), else None."""
    parameters = function.child_by_field_name("parameters")
    if parameters is None:
        return []
    out: list[str | None] = []
    for parameter in parameters.named_children:
        if parameter.type == "comment":
            continue
        if parameter.type == "assignment_pattern":  # JavaScript
            left = parameter.child_by_field_name("left")
            right = parameter.child_by_field_name("right")
        else:  # TypeScript: `p: boolean = false` is a required parameter with a value
            left = parameter.child_by_field_name("pattern")
            right = parameter.child_by_field_name("value")
        off = (
            left is not None
            and left.type == "identifier"
            and right is not None
            and _text(right) in _OFF
        )
        out.append(_text(left) if off else None)
    return out


def _snippet(content: bytes, node: ts.Node) -> str:
    text = content[node.start_byte : node.end_byte].decode("utf-8", errors="replace")
    text = " ".join(text.split())
    return text if len(text) <= SNIPPET_CHARS else text[:SNIPPET_CHARS] + "..."
