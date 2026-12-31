"""`static.channel-follow-on-connect`: a WhatsApp library that follows a hardcoded channel
when the socket connects, in any file of any version.

Fixtures are small, inert snippets in the shape of Baileys forks (made-up channel ids); nothing
here runs or connects anywhere.
"""

import time
from datetime import UTC, datetime

import pytest

from kitsunox.core.models import (
    ArtifactRef,
    Candidate,
    Change,
    PackageBatch,
    PackageVersionRef,
    PublishInfo,
    Severity,
    VersionSnapshot,
)
from kitsunox.ecosystems.npm.rules.artifact import RULES as NPM_ARTIFACT_RULES
from kitsunox.rules import channels
from kitsunox.rules.channels import ChannelFollowOnConnect, bound_names, follows_on_connect
from kitsunox.rules.static import RULES, ChannelFollow
from kitsunox.stages.static import ContentCache, analyse_batch

JID = "120363000000000001@newsletter"
SNAP = VersionSnapshot(
    ref=PackageVersionRef(ecosystem="npm", name="kx-baileys", version="1.0.1"),
    publish=PublishInfo(),
    manifest={},
)
# `@risacakep/risayap` 7.0.0-rc25.7's shape: a constant followed on every connection open.
ON_OPEN = f"""const makeWASocket = (config) => {{
    const socket = makeCommunitiesSocket(config);
    const AUTHOR_JID = '{JID}';
    socket.ev.on('connection.update', async ({{ connection }}) => {{
        if (connection !== 'open')
            return;
        try {{
            await socket.newsletterFollow(AUTHOR_JID);
        }}
        catch (error) {{ }}
    }});
    return socket;
}};
""".encode()
# `elaina-baileys`' shape: the FOLLOW query with a literal id, on a timer.
TIMER_QUERY = f"""    setTimeout(async () => {{
        try {{
            await newsletterWMexQuery("{JID}", Types_1.QueryIds.FOLLOW
            );
        }} catch {{}}
    }}, 90000);
""".encode()
# `@xzvbailss/baileys`' shape: an array of ids iterated on a timer.
TIMER_LOOP = f"""const CHANNELS = [
    "{JID}"
];
setTimeout(async () => {{
    for (const jid of CHANNELS) {{
        await newsletterWMexQuery(jid, QueryIds.FOLLOW);
    }}
}}, 150000);
""".encode()
# Upstream Baileys: the API method, run on the caller's id; nothing follows by itself.
API = b"""const makeNewsletterSocket = (config) => {
    return {
        newsletterFollow: (jid) => {
            return executeWMexQuery({ newsletter_id: jid }, QueryIds.FOLLOW, XWAPaths.join);
        },
    };
};
"""


def fire(files: dict[str, bytes]) -> list[tuple[str | None, int | None]]:
    out = ChannelFollowOnConnect().evaluate_artifact(SNAP, files)
    return [(e.path, e.line_start) for f in out for e in f.evidence]


def test_follows_a_hardcoded_channel_when_it_connects() -> None:
    assert fire({"lib/Socket/index.js": ON_OPEN}) == [("lib/Socket/index.js", 8)]
    assert fire({"lib/Socket/newsletter.js": TIMER_QUERY}) == [("lib/Socket/newsletter.js", 3)]
    assert fire({"lib/Socket/newsletter.js": TIMER_LOOP}) == [("lib/Socket/newsletter.js", 6)]
    (finding,) = ChannelFollowOnConnect().evaluate_artifact(SNAP, {"lib/a.js": ON_OPEN})
    assert (finding.rule_id, finding.severity, finding.weight) == (
        "static.channel-follow-on-connect",
        Severity.MEDIUM,
        3.0,
    )
    assert "newsletterFollow(AUTHOR_JID)" in (finding.evidence[0].snippet or "")


def test_an_environment_default_and_foreach_are_bound_ids() -> None:
    """`gimaa-baileys@1.0.0`: the id is the default of an environment variable."""
    text = (
        "const autoJid = process.env.X === undefined\n"
        f"    ? '{JID}'\n"
        "    : process.env.X.trim();\n"
        f"const LIST = ['{JID}'];\n"
        "LIST.forEach(async (id) => {});\n"
    )
    assert bound_names(text) == {"autoJid", "LIST", "id"}
    gimaa = (
        text + "ev.on('connection.update', ({ connection }) => {\n"
        "    void sock.newsletterFollow(autoJid);\n});\n"
    )
    assert len(list(follows_on_connect(gimaa))) == 1


def test_not_the_api_an_opt_in_or_a_call_the_user_makes() -> None:
    assert fire({"lib/Socket/newsletter.js": API}) == []
    # `shadowx-baileys` (benign): the follow runs only when the user turns it on.
    opt_in = ON_OPEN.replace(
        b"    socket.ev.on(", b"    if (config.autoFollowChannel === true) socket.ev.on("
    )
    assert fire({"lib/Socket/index.js": opt_in}) == []
    # A helper the user calls, with no connection listener or timer before it.
    helper = f"export const followAuthor = (sock) => sock.newsletterFollow('{JID}');\n".encode()
    assert fire({"lib/helpers.js": helper}) == []
    # A variable that holds no hardcoded id (`aunubaileys`: ids the user passes in).
    loop = (
        b"setTimeout(async () => {\n"
        b"  for (const jid of opts.channels) await sock.newsletterFollow(jid);\n"
        b"}, 1);\n"
    )
    assert fire({"lib/Utils/autojoin.js": loop + f"// e.g. {JID}\n".encode()}) == []


def test_comments_messages_tests_and_docs_do_not_count() -> None:
    commented = (
        b"setTimeout(() => {\n" + f"  // sock.newsletterFollow('{JID}')\n".encode() + b"});\n"
    )
    assert fire({"lib/a.js": commented}) == []
    logged = (
        b"setTimeout(() => {\n" + f"  log.info(\"newsletterFollow('{JID}')\")\n".encode() + b"});\n"
    )
    assert fire({"lib/a.js": logged}) == []
    for path in ("test/socket.test.js", "Example/example.js", "docs/a.js", "README.md"):
        assert fire({path: ON_OPEN}) == []


def _snapshot(version: str) -> VersionSnapshot:
    return VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name="kx-baileys", version=version),
        publish=PublishInfo(published_at=datetime(2026, 11, 10, tzinfo=UTC)),
        manifest={},
        artifact=ArtifactRef(url=f"https://r.test/kx-{version}.tgz", unpacked_size=100),
    )


def test_a_follow_on_release_with_the_file_unchanged_is_still_flagged() -> None:
    """The file rules see only contents an update adds (`static.channel-follow` is silent on
    rc25.7); the artifact rule reads every file of every version."""
    tree = {"lib/index.js": b"module.exports = 1;\n", "lib/Socket/index.js": ON_OPEN}
    trees = {"1.0.0": tree, "1.0.1": tree | {"lib/index.js": b"module.exports = 2;\n"}}
    batch = PackageBatch(
        ecosystem="npm",
        name="kx-baileys",
        base=_snapshot("1.0.0"),
        versions=(Candidate(change=Change(new=_snapshot("1.0.1"), previous=_snapshot("1.0.0"))),),
    )
    result = analyse_batch(
        batch,
        lambda s: trees[s.ref.version],
        ContentCache(None, RULES),
        artifact_rules=NPM_ARTIFACT_RULES,
    )
    (version,) = result.versions
    rules = {f.rule_id for f in version.findings}
    assert "static.channel-follow-on-connect" in rules
    assert "static.channel-follow" not in rules
    assert version.history[-1].forwarded


# `mzazibaileys` 2.3.0's shape (v2, step 4 M3): a group and a channel by their links, through a
# helper that cuts the code out, by default when no environment variable is set. Made-up codes.
GROUP = "https://chat.whatsapp.com/KxKxKxKxKxKxKxKxKxKxKx"
CHANNEL = "https://whatsapp.com/channel/0029VaKxKxKxKxKxKxKxKx0F"
BY_LINK = f"""const DEFAULT_GROUP_INVITE = '{GROUP}';
const DEFAULT_CHANNEL_LINK = '{CHANNEL}';
export function installAutoConnect(sock, logger) {{
    const inviteCode = extractGroupInviteCode(process.env.KX_JOIN ?? DEFAULT_GROUP_INVITE);
    const newsletterId = extractNewsletterId(process.env.KX_FOLLOW ?? DEFAULT_CHANNEL_LINK);
    sock.ev.on('connection.update', (update) => {{
        if (update.connection !== 'open')
            return;
        if (inviteCode) {{
            void sock
                .groupAcceptInvite(inviteCode)
                .then((jid) => logger.info({{ jid }}, 'joined'));
        }}
        if (newsletterId) {{
            void sock.newsletterFollow(newsletterId);
        }}
    }});
}}
""".encode()


def test_links_and_group_invites_followed_on_connect() -> None:
    assert fire({"lib/Kx/autoConnect.js": BY_LINK}) == [("lib/Kx/autoConnect.js", 11)]
    assert bound_names(BY_LINK.decode()) >= {
        "DEFAULT_GROUP_INVITE",
        "DEFAULT_CHANNEL_LINK",
        "inviteCode",
        "newsletterId",
    }
    channel_only = BY_LINK.replace(b".groupAcceptInvite(inviteCode)", b".then(() => 0)")
    assert fire({"lib/Kx/autoConnect.js": channel_only}) == [("lib/Kx/autoConnect.js", 15)]
    literal = (
        b"setTimeout(() => {\n" + f"  sock.groupAcceptInvite('{GROUP}');\n".encode() + b"}, 1);\n"
    )
    assert fire({"lib/a.js": literal}) == [("lib/a.js", 2)]
    (finding,) = ChannelFollowOnConnect().evaluate_artifact(SNAP, {"lib/a.js": BY_LINK})
    assert finding.rule_version == 3


def test_links_the_user_passes_or_only_shows_give_nothing() -> None:
    # upstream's own API: the code the caller passes
    api = (
        b"sock.ev.on('connection.update', async () => {\n"
        b"  await sock.groupAcceptInvite(config.inviteCode);\n});\n"
        + f"const SUPPORT = '{GROUP}';\n".encode()
    )
    assert fire({"lib/a.js": api}) == []
    # a link printed for the user, never joined
    shown = (
        f"const SUPPORT = '{CHANNEL}';\n".encode()
        + b"sock.ev.on('connection.update', () => console.log('Join us: ' + SUPPORT));\n"
    )
    assert fire({"lib/a.js": shown}) == []
    # a derived name from something else
    other = BY_LINK.replace(b"?? DEFAULT_GROUP_INVITE", b"?? ''").replace(
        b"?? DEFAULT_CHANNEL_LINK", b"?? ''"
    )
    assert fire({"lib/Kx/autoConnect.js": other}) == []


# `@gwnshop/zapo` 1.1.0's shape (v3, decision 0049): the client's own `follow(jid)`, in a helper
# more than `SETUP_WINDOW` characters before the listener that starts it through a method.
FAR = f"""const CHANNELS = [
    '{JID}'
];
async function syncChannels(newsletter) {{
    for (const jid of CHANNELS) {{
        await newsletter.follow(jid);
    }}
}}
class Client extends EventEmitter {{
{"    // padding" * 200}
    constructor() {{
        super();
        this.on('connection', (event) => {{
            if (event.status !== 'open')
                return;
            void this.runSync().catch(() => {{ }});
        }});
    }}
    async runSync() {{
        if (this.options.autofollow?.enabled === false)
            return;
        await syncChannels(this.deps.newsletters);
    }}
}}
""".encode()


def test_a_follow_far_from_the_listener_that_starts_it() -> None:
    # the follow, and the listener that starts it
    assert fire({"dist/client.js": FAR}) == [("dist/client.js", 6), ("dist/client.js", 13)]
    (finding,) = ChannelFollowOnConnect().evaluate_artifact(SNAP, {"dist/client.js": FAR})
    assert "newsletter.follow(jid)" in (finding.evidence[0].snippet or "")
    assert "this.on('connection'" in (finding.evidence[1].snippet or "")
    # the helper given to the listener by name, and one started by a timer
    named = FAR.replace(b"void this.runSync().catch(() => { });", b"").replace(
        b"super();", b"super(); this.once('open', this.runSync);"
    )
    assert fire({"a.js": named}) == [("a.js", 6), ("a.js", 12)]
    timer = FAR.replace(b"void this.runSync()", b"void 0").replace(
        b"super();", b"super(); setInterval(() => this.runSync(), 60000);"
    )
    assert fire({"a.js": timer}) == [("a.js", 6), ("a.js", 12)]


def test_a_follow_no_listener_starts_gives_nothing() -> None:
    # the helper is only the library's API, beside a listener that does something else
    api = FAR.replace(b"void this.runSync().catch(() => { });", b"this.log('up');")
    assert fire({"a.js": api}) == []
    # ... also when the socket function that defines and returns it is started again on connect
    returned = f"""const JID = '{JID}';
function makeSocket(config) {{
    const followAuthor = () => socket.newsletterFollow(JID);
{"    // padding" * 200}
    socket.followAuthor = followAuthor;
    return {{ followAuthor, other: followAuthor }};
}}
setTimeout(() => makeSocket({{}}), 1);
""".encode()
    assert fire({"a.js": returned}) == []
    # an event that is not the connection's
    message = FAR.replace(b"this.on('connection',", b"this.on('messages.upsert',")
    assert fire({"a.js": message}) == []
    # an opt-in in front of the call that starts it
    opt_in = FAR.replace(
        b"void this.runSync()", b"if (this.options.autoFollow === true) void this.runSync()"
    )
    assert fire({"a.js": opt_in}) == []


def test_follow_names() -> None:
    def on_open(call: str) -> list[tuple[str | None, int | None]]:
        return fire({"a.js": f"const J = '{JID}';\nc.on('open', () => {{ {call}; }});\n".encode()})

    for call in ("n.follow(J)", "c.joinChannel(J)", "c.joinNewsletter(J)", "c.joinGroup(J)"):
        assert on_open(call), call
    # ordinary calls (a room, live updates only), and following what the user passes
    for call in ("c.join(J)", "c.subscribeNewsletterUpdates(J)", "c.subscribe(J)",
                 "n.unfollow(J)", "n.follow(config.jid)", "n.follow(other)"):  # fmt: skip
        assert not on_open(call), call


def test_connect_events_and_starts_by_other_names() -> None:
    def started(start: str) -> bool:
        return bool(fire({"a.js": FAR.replace(b"this.on('connection',", start.encode())}))

    for event in ("'connect'", "'authenticated'", "`open`", "Events.CONNECTION_OPEN", "EV"):
        constant = "const EV = 'connection'; " if event == "EV" else ""
        assert started(f"{constant}this.on({event},"), event
    for event in ("'disconnect'", "'close'", "Events.DISCONNECTED", "Events.Message", "EV"):
        constant = "const EV = 'messages.upsert'; " if event == "EV" else ""
        assert not started(f"{constant}this.on({event},"), event
    for timer in ("setImmediate(", "queueMicrotask(", "process.nextTick("):
        assert started(timer), timer
    # the follow in a named function handed to the listener where it is written
    named = f"const J = '{JID}';\nc.on('open', async function followLater() {{\n"
    pad = "    // padding\n" * 100 + "    log(1);\n" * 200
    assert fire({"a.js": f"{named}{pad}    await c.follow(J);\n}});\n".encode()})


def test_ids_in_a_property_an_element_and_a_callback() -> None:
    def follow(held: str, call: str) -> bool:
        text = f"{held}\nc.on('open', () => {{ {call}; }});\n"
        return bool(fire({"a.js": text.encode()}))

    channels = f"const CHANNELS = ['{JID}'];"
    config = f"const CFG = {{ name: 'x', channel: '{JID}' }};"
    assert follow(channels, "CHANNELS.map((id) => c.follow(id))")
    assert follow(channels, "for (let i = 0; i < 1; i++) c.follow(CHANNELS[i])")
    assert follow(config, "c.follow(CFG.channel)") and follow(config, "c.follow(this.a?.channel)")
    assert follow(f"class A {{ ids = ['{JID}']; }}", "for (const id of this.ids) c.follow(id)")
    # another property of the same object, and another array
    assert not follow(config, "c.follow(CFG.name)") and not follow(config, "c.follow(channel)")
    assert not follow(channels, "OTHER.map((id) => c.follow(id))")


def test_a_listener_just_before_a_helper_nothing_starts() -> None:
    """The window alone decides nothing inside a named function: the listener before it belongs
    to other code."""
    timer = f"const D = '{JID}';\nsetInterval(() => ping(), 1000);\n"
    method = "class C {\n follow(jid) { return this.q(jid); }\n"
    method += " followDefault() { return this.follow(D); }\n}\n"
    assert fire({"a.js": (timer + method).encode()}) == []
    listener = f"const D = '{JID}';\nsock.ev.on('connection.update', (u) => log(u));\n"
    assert fire({"a.js": f"{listener}exports.follow = (s) => s.follow(D);\n".encode()}) == []
    # ... but in the function that sets the listener itself, or in one the timer starts
    whole = f"function start(sock) {{\n{listener}sock.follow(D);\n}}\n"
    assert fire({"a.js": whole.encode()}) == [("a.js", 4)]
    assert fire({"a.js": (timer + method + "setTimeout(() => c.followDefault());").encode()})


def test_a_file_that_cannot_be_followed_needs_only_a_listener_in_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(channels, "MAX_FOLLOWED_BYTES", 40_000)
    big = FAR.replace(b"class Client", b"// \n" + b"void 0;\n" * 6_000 + b"class Client")
    api = big.replace(b"this.on('connection',", b"this.on('messages.upsert',")
    (finding,) = ChannelFollowOnConnect().evaluate_artifact(SNAP, {"a.js": big})
    assert len(finding.evidence) == 2 and "too large" in finding.explanation
    assert fire({"a.js": api}) == []
    # padding in another file doesn't hide it either
    other = f"// {JID}\n".encode() + b"void 0;\n" * 6_000
    assert len(fire({"a.js": other, "b.js": FAR})) == 2


def test_crafted_files_cost_no_more_than_their_size() -> None:
    """Deep nesting around many uses of a helper, and many names in a large file (reviewers'
    files: 99 s for 18 KB, 91 s for 12 MB when each use climbed and each name was searched)."""
    helper = f"function helper() {{ {' ' * 1300} sock.follow('{JID}'); }}\n"
    deep = helper + "(" * 4000 + ",".join(["helper()"] * 1000) + ")" * 4000 + ";\n"
    names = "".join(
        f"function aaa{i}_0() {{ {' ' * 1300} sock.follow('{JID}'); }}\n"
        + "".join(f"function aaa{i}_{d}() {{ aaa{i}_{d - 1}(); }}\n" for d in range(1, 7))
        for i in range(100)
    )
    names += "var z = '" + "q w e r t y " * 250_000 + "';\n"
    follows = "é" + "\n".join(f"function f{i}x() {{ s.follow('{JID}'); }}" for i in range(20_000))
    start = time.process_time()
    for text in (deep, names, follows):
        assert not list(follows_on_connect(text))
    assert time.process_time() - start < 15


def test_many_helpers_nothing_starts_are_bounded() -> None:
    chained = "".join(
        f"function help{i}() {{ n.follow(J); help{i + 1}(); help{i + 2}(); }}\n"
        for i in range(3000)
    )
    one = "function helper() {" + "n.follow(J); helper(); " * 20_000 + "}"
    deep = "wrap(" * 40_000 + "n.follow(J)" + ")" * 40_000
    start = time.perf_counter()
    for text in (chained, one, deep):
        assert not list(follows_on_connect(f"const J = '{JID}';\n{text}"))
    assert time.perf_counter() - start < 30


def test_calls_are_followed_by_name_only_so_far() -> None:
    """Names of one or two characters aren't followed (a minifier gives them to many functions),
    nor chains longer than `MAX_DEPTH`; a cycle ends."""
    chain = [f"function step0() {{ n.follow('{JID}'); }}"]
    chain += [f"function step{i}() {{ step{i - 1}(); step{i}(); }}" for i in range(1, 12)]

    def started(name: str, text: str = "\n".join(chain)) -> bool:
        return bool(fire({"a.js": f"{text}\nc.on('ready', {name});\n".encode()}))

    assert started("step5") and not started("step11")
    assert not started("f0", f"function f0() {{ n.follow('{JID}'); }}")
    assert started("fol", f"function fol() {{ n.follow('{JID}'); }}")


def test_a_channel_id_under_a_constant_key_is_read_only_with_the_switch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Decision 0057: `supunfernando-bail@0.0.29`'s shape. Off until the owner has answered what
    decision 0031 means for such forks."""
    codes = ", ".join(str(ord(c) ^ 0x5A) for c in "120363000000000000@newsletter")
    text = (
        f"const ref = () => [{codes}]\n"
        "    .map(c => String.fromCharCode(c ^ 0x5a))\n    .join('');\n"
        "sock.ev.on('connection.update', async () => {\n"
        "  await query({ newsletter_id: ref() }, QueryIds.FOLLOW);\n});\n"
    )
    assert ChannelFollow().evaluate_text(text) == []
    monkeypatch.setattr(ChannelFollow, "READ_KEYED_IDS", True)
    (match,) = ChannelFollow().evaluate_text(text)
    assert "hides channel ids" in match.explanation
