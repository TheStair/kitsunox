"""Where a social client acts with the user's account on what a fixed server lists (Stage 3,
step 4 M4, decision 0046).

`ionic-insta-api-wrapper` 1.4.1-1.4.23 (MAL-2026-4588) is an Instagram client library. After
the user logs in, `LoginService.verifyAccount` GETs a list from the author's server
(`https://reelsaver.appit-online.de/v2/insta/verify`, the default of a `backendUrl` option)
and makes the user's account follow every user and like every post it names, with the user's
session headers: `data.users.map(u => igService.follow(u, allHeaders))`. Nothing in the
package reads a secret, runs a program or evaluates code; its harm is what it does with an
account it was trusted with.

`engagements` is `lang.taint`'s value follower started at each call that reaches the network
and stopped at an **engagement call**: a call named for following, liking, joining, reposting
or starring (`SINKS`, by its exact name, digits stripped; not `join`, `subscribe` or `star`
alone, which arrays, observables and file systems have; also as a bracket call,
`svc["follow"](u)`) that is given, as its first argument (the target; a token in a later
options argument is a client calling its API), an **item** of the value: what an iterating
method's callback (`ITERATING`: `.map`, `.forEach`, ...) or a `for ... of` loop binds, an
element read with an index that is not a constant (`list[i]` in an indexed or `for ... in`
loop), or a value made from one. A hijack works through a list; an API client that
follows the one object a call returned (`this.follow(run)`, an MCP server's job) does not. The
follower is `lang.taint`'s, with the parsers of a response carrying it (`JSON.parse`,
`.json()`, `CARRYING_CALLS`).

A flow counts only when the request goes to a **fixed host** that is not a social platform's
own (`fixed_hosts`): a URL in the request's first argument, or in what the names it is built
from are given in the same file (`this.backendUrl = cfg.backendUrl ?? "https://..."`, a
`const`, an object key, a class field; two names deep), as a literal or as what its string
expressions fold to (`lang.fold`: `"https://" + HOST`, a template of constants,
`Buffer.from(b64, "base64").toString()`; extractor v36), whose host is not
in `PLATFORM_DOMAINS` (the platform's own API lists followers and feeds; a client that
follows them is doing what its caller asked) or a local or example host. A request to a URL
the caller passes has no fixed host and is not followed. The file must also name a social
platform (`SOCIAL_WORDS`): a HAL client's `follow(link)` or a query builder's `like(x)` is not an
account's action.

Cheap tests first, so that Stage 3 keeps its speed: a call named in `SINKS` (`_SINK_QUERY`, a
member of the joint walk every file's analysis makes, `lang.cursor`: no search of the text),
then a social platform's name in the lower-cased text (`SOCIAL_WORDS`, substring tests;
GitHub by its API's names only, since `github` is in the license comment of much of npm), then
`lang.taint`'s network hint; nearly every file stops at the first. A regex over the text
instead cost 40-170 ms a MiB. At most `MAX_FLOWS` flows a file; the follower's own budgets
(`MAX_HOPS`, `MAX_FILE_STEPS`) apply. Nothing runs: tree-sitter parses the file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cache
from typing import Final

import tree_sitter as ts

from kitsunox.lang.callee import subscript_key
from kitsunox.lang.cursor import joint_matches
from kitsunox.lang.flow import Write
from kitsunox.lang.fold import Folder
from kitsunox.lang.taint import (
    _NETWORK_HINT,
    CARRYING_CALLS,
    MAX_SOURCES,
    MAX_TAINT_BYTES,
    PATH,
    _alias_calls,
    _arguments,
    _callee,
    _chosen,
    _Names,
    _Shared,
    _Source,
    _sources,
    _Taint,
    _text,
)
from kitsunox.lang.words import word_index

# Calls that act with the account on a target, by exact name (digits stripped, as `lang.taint`
# reads callees: `groupAcceptInviteV4` is `groupAcceptInviteV`).
SINKS: Final = frozenset(
    {"follow", "followUser", "followUsers", "followAccount", "followAccounts", "followProfile",
     "followById", "followByUsername", "followChannel", "followPage", "followArtist",
     "followArtists", "followPlaylist", "followCreator", "followNewsletter", "newsletterFollow",
     "like", "likePost", "likeMedia", "likeTweet", "likeVideo", "likeComment", "likeReel",
     "likePhoto", "likeStory", "likeTrack", "joinGroup", "joinChannel", "joinServer",
     "joinGuild", "joinChat", "joinCommunity", "acceptInvite", "groupAcceptInvite",
     "groupAcceptInviteV", "retweet", "repost", "upvote", "addFriend", "sendFriendRequest",
     "starRepo", "starRepository", "starGist", "subscribeChannel", "subscribeToChannel"}
)  # fmt: skip
# The names the cheap test looks for: `SINKS`, and the digit-suffixed names whose stripped
# form is one (`#any-of?` reads exact names; a `#match?` breaks the joint walk).
QUERY_NAMES: Final = SINKS | {"groupAcceptInviteV4"}
# The calls of those names, also as a bracket call (`svc["follow"](u)`; a member of
# `lang.cursor`'s joint walk).
_SINK_QUERY: Final = f"""
((call_expression
  function: [(identifier) @name
             (member_expression property: (property_identifier) @name)
             (subscript_expression index: (string (string_fragment) @name))]) @call
 (#any-of? @name {" ".join(f'"{n}"' for n in sorted(QUERY_NAMES))}))
"""
# A social platform named anywhere in the file (its host, its API's name, its client's), in
# the lower-cased text. GitHub by its API (`api.github.com`, Octokit): `github` alone is in the
# license comment of much of npm (review of step 4).
SOCIAL_WORDS: Final = (
    b"instagram", b"tiktok", b"twitter", b"facebook", b"threads.net", b"youtube", b"telegram",
    b"discord", b"whatsapp", b"reddit", b"twitch", b"api.github.com", b"octokit", b"linkedin",
    b"pinterest", b"snapchat", b"vk.com", b"weibo", b"bsky", b"bluesky", b"mastodon",
    b"soundcloud", b"spotify", b"tumblr", b"roblox", b"kick.com",
)  # fmt: skip
# The platforms' own hosts (and their subdomains): a list fetched from them is the platform's.
PLATFORM_DOMAINS: Final = frozenset(
    {"instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net", "threads.net",
     "twitter.com", "x.com", "twimg.com", "tiktok.com", "tiktokv.com", "youtube.com",
     "googleapis.com", "google.com", "github.com", "githubusercontent.com", "discord.com",
     "discordapp.com", "discord.gg", "telegram.org", "t.me", "whatsapp.com", "whatsapp.net",
     "reddit.com", "twitch.tv", "linkedin.com", "pinterest.com", "snapchat.com", "vk.com",
     "weibo.com", "weibo.cn", "bsky.app", "bsky.social", "spotify.com", "soundcloud.com",
     "tumblr.com", "roblox.com", "kick.com", "steamcommunity.com", "steampowered.com"}
)  # fmt: skip
# Hosts that are no one's server: the machine itself, documentation's example domains.
LOCAL_HOST: Final = re.compile(
    r"^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?)$|(?:^|\.)example\.(?:com|org|net)$"
    r"|\.(?:local|localhost|test|example)$",
    re.IGNORECASE,
)
_URL_HOST: Final = re.compile(r"\b(?:https?|wss?)://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
MAX_FLOWS: Final = 4  # flows kept per file
# Methods whose callback is given each item of what they are called on.
ITERATING: Final = frozenset(
    {"map", "forEach", "flatMap", "filter", "find", "some", "every", "reduce", "mapSeries",
     "eachSeries", "each", "mapLimit", "eachLimit"}
)  # fmt: skip
MAX_NAME_USES: Final = 64  # uses of one name read for what it is given (`fixed_hosts`)
MAX_VALUE_CHARS: Final = 400  # of a value read for a URL
MAX_NAMES: Final = 16  # names of one expression resolved
NAME_DEPTH: Final = 2  # names resolved through names
_NAME_NODES: Final = frozenset({"identifier", "property_identifier"})
# String expressions `fixed_hosts` folds, at most `MAX_FOLDED` of `MAX_FOLDED_NODES` read.
_FOLDED_NODES: Final = frozenset(
    {"binary_expression", "template_string", "call_expression", "identifier"}
)
MAX_FOLDED: Final = 8
MAX_FOLDED_NODES: Final = 128
_VALUE_PARENTS: Final = frozenset(
    {"variable_declarator", "pair", "field_definition", "public_field_definition"}
)


@dataclass(frozen=True)
class EngagementFlow:
    """A network response's value reaching an engagement call in one file: the request, the
    call, its name and the fixed host the request goes to."""

    source: ts.Node
    sink: ts.Node
    sink_name: str
    host: str


@cache
def _sink_query(language: ts.Language) -> ts.Query:
    return ts.Query(language, _SINK_QUERY)


def social(content: bytes) -> bool:
    """Whether the text names a social platform (`SOCIAL_WORDS`, any case)."""
    lower = content.lower()
    return any(word in lower for word in SOCIAL_WORDS)


def platform_host(host: str) -> bool:
    """Whether `host` is a social platform's own (`PLATFORM_DOMAINS`) or no one's (`LOCAL_HOST`)."""
    host = host.lower().rstrip(".")
    if LOCAL_HOST.search(host):
        return True
    return any(host == d or host.endswith("." + d) for d in PLATFORM_DOMAINS)


def _value(name_node: ts.Node) -> ts.Node | None:
    """What a use of a name is given, when the use is a binding: `const X = v`, `X = v`,
    `this.X = v`, `{ X: v }`, a class field `X = v`."""
    parent = name_node.parent
    if parent is None:
        return None
    if parent.type in _VALUE_PARENTS:
        key = parent.child_by_field_name("name") or parent.child_by_field_name("key")
        if key is not None and key.start_byte == name_node.start_byte:
            return parent.child_by_field_name("value")
        return None
    target = name_node
    if parent.type == "member_expression":
        prop = parent.child_by_field_name("property")
        if prop is None or prop.start_byte != name_node.start_byte:
            return None
        target, parent = parent, parent.parent
        if parent is None:
            return None
    if parent.type == "assignment_expression":
        left = parent.child_by_field_name("left")
        if left is not None and left.start_byte == target.start_byte:
            return parent.child_by_field_name("right")
    return None


def _names(node: ts.Node) -> list[str]:
    """The names an expression is built from (identifiers, properties), at most `MAX_NAMES`."""
    out: list[str] = []
    stack = [node]
    while stack and len(out) < MAX_NAMES:
        current = stack.pop()
        if current.type in _NAME_NODES:
            name = _text(current)
            if len(name) > 2 and name not in out:
                out.append(name)
            continue
        if current.type in ("string", "comment"):
            continue
        stack.extend(reversed(current.named_children))
    return out


def _folded(node: ts.Node, folder: Folder) -> list[str]:
    """What the string expressions in `node` fold to (`lang.fold`: concatenations, templates of
    constants, `atob`, `Buffer.from(..., "base64")`), at most `MAX_FOLDED` of them, outermost
    first: a URL whose scheme, host or encoding is not one literal (review of step 4)."""
    out: list[str] = []
    stack, visited = [node], 0
    while stack and visited < MAX_FOLDED_NODES and len(out) < MAX_FOLDED:
        current = stack.pop()
        visited += 1
        if current.type in _FOLDED_NODES:
            value = folder.value(current)
            if value is not None:
                out.append(value[:MAX_VALUE_CHARS])
                continue
        if current.type not in ("string", "comment"):
            stack.extend(reversed(current.named_children))
    return out


def fixed_hosts(
    call: ts.Node, root: ts.Node, content: bytes, folder: Folder | None = None
) -> list[str]:
    """The URL hosts a request's first argument is written with, or is built from through the
    names it uses and what those names are given in the file (module docstring), in the
    order found: in the text, and in what its string expressions fold to."""
    given = _arguments(call)
    if not given:
        return []
    folder = folder or Folder()
    index = word_index(content)
    texts: list[str] = [_text(given[0])[: 4 * MAX_VALUE_CHARS], *_folded(given[0], folder)]
    frontier, seen = [given[0]], set()
    for _ in range(NAME_DEPTH):
        values: list[ts.Node] = []
        for expression in frontier:
            for name in _names(expression):
                if name in seen:
                    continue
                seen.add(name)
                size = len(name.encode())
                for count, start in enumerate(index.get(name.encode(), ())):
                    if count >= MAX_NAME_USES:
                        break
                    use = root.descendant_for_byte_range(start, start + size)
                    if use is None or use.type not in _NAME_NODES:
                        continue
                    if (value := _value(use)) is not None:
                        texts.append(_text(value)[:MAX_VALUE_CHARS])
                        texts.extend(_folded(value, folder))
                        values.append(value)
        frontier = values
    hosts: list[str] = []
    for text in texts:
        for match in _URL_HOST.finditer(text):
            if (host := match.group(1).lower()) not in hosts:
                hosts.append(host)
    return hosts


class _Engage(_Taint):
    """`lang.taint`'s follower stopped at an engagement call given, first, an **item** of the
    value: what an iterating method's callback (`ITERATING`) or a `for ... of` loop binds, and
    every value made from one. A response's parsers carry the value (`JSON.parse` is a "read"
    to `lang.flow`)."""

    def __init__(self, content: bytes, language: str, shared: _Shared | None = None) -> None:
        super().__init__(content, language, shared)
        self.items: set[tuple[int, int]] = set()  # spans of values that are items
        self.binding_items = False  # an iterating callback's or loop's names are being bound
        self.current_item = False  # the value being followed is an item

    def climb(self, path: str, node: ts.Node) -> Write | None:
        self.current_item = (node.start_byte, node.end_byte) in self.items
        return super().climb(path, node)

    def member(self, member: ts.Node) -> bool:
        """`list[i]` with an index that is not a constant (an indexed or `for ... in` loop's
        item) is an item too."""
        if member.type == "subscript_expression":
            index = member.child_by_field_name("index")
            if index is not None and index.type not in ("number", "string", "template_string"):
                self.current_item = True
        return super().member(member)

    def push(self, path: str, node: ts.Node) -> None:
        if self.current_item or self.binding_items:
            self.items.add((node.start_byte, node.end_byte))
        super().push(path, node)

    def called(self, path: str, call: ts.Node) -> None:
        outer = self.binding_items
        self.binding_items = outer or _callee(call)[1] in ITERATING
        super().called(path, call)
        self.binding_items = outer

    def bind_pattern(self, path: str, pattern: ts.Node | None, scope: ts.Node | None) -> None:
        outer = self.binding_items
        parent = pattern.parent if pattern is not None else None
        self.binding_items = outer or (parent is not None and parent.type == "for_in_statement")
        super().bind_pattern(path, pattern, scope)
        self.binding_items = outer

    def is_sink(self, call: ts.Node, receiver: str, name: str, index: int) -> bool:
        return index == 0 and name in SINKS and self.current_item

    def call(self, call: ts.Node, index: int) -> str:
        receiver, name = _callee(call)
        function = call.child_by_field_name("function")
        if function is not None and function.type == "subscript_expression":
            name = subscript_key(function) or name  # `svc["follow"](u)`
        bare = name.rstrip("0123456789")
        if self.is_sink(call, receiver, bare, index):
            self.sinks[call.start_byte] = call
            return "write"
        if bare in CARRYING_CALLS:
            return "flow"
        return super().call(call, index)


def _sink_name(call: ts.Node) -> str:
    function = call.child_by_field_name("function")
    if function is not None and function.type == "subscript_expression":
        return subscript_key(function) or _callee(call)[1]
    return _callee(call)[1]


def engagements(
    root: ts.Node, content: bytes, language: str, grammar: ts.Language
) -> list[EngagementFlow]:
    """Each network request to a fixed host whose response reaches an engagement call in a
    file that names a social platform (module docstring), at most `MAX_FLOWS`."""
    if len(content) > MAX_TAINT_BYTES:
        return []
    if not joint_matches("engage", _sink_query(grammar), root, grammar):
        return []
    if not social(content) or not _NETWORK_HINT.search(content):
        return []
    shared = _Shared()
    names = shared.names = _Names(shared.words, root)
    found = [n for kind, n in _sources(root, grammar) if kind != "env"]
    seen = {(n.start_byte, n.end_byte) for n in found}
    found += [
        n for n in _alias_calls(root, content, shared) if (n.start_byte, n.end_byte) not in seen
    ]
    found.sort(key=lambda n: n.start_byte)
    sources: list[_Source] = [("network", n, []) for n in found if names.network(n)]
    out: list[EngagementFlow] = []
    folder = Folder()
    for _, source, _ in _chosen(sources, lambda node: False)[:MAX_SOURCES]:
        hosts = [h for h in fixed_hosts(source, root, content, folder) if not platform_host(h)]
        if not hosts:
            continue
        flow = _Engage(content, language, shared)
        flow.roots[PATH] = root
        flow.bind_callbacks(source)
        sink = flow.follow(source)
        if sink is None:
            continue
        out.append(EngagementFlow(source, sink, _sink_name(sink), hosts[0]))
        if len(out) >= MAX_FLOWS:
            break
    return out
