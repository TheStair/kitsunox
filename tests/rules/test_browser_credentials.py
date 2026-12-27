"""`static.browser-credential-decrypt` (decision 0039): one file that names Chromium's whole
credential-decryption chain. The fixtures are inert text, never run: each is the shape of a
decryptor (where the key is, what unprotects it, what it opens), with no real paths read and
nothing sent anywhere."""

from __future__ import annotations

import base64
import time

import pytest

from kitsunox.core.models import Severity
from kitsunox.core.rules import FileMatch, rules_fingerprint
from kitsunox.rules.browser_credentials import (
    HIDDEN_NOTE,
    NEAR,
    SPREAD_BYTES,
    BrowserCredentialDecrypt,
    joined,
)
from kitsunox.rules.static import RULES
from kitsunox.stages.correlate import decide
from kitsunox.stages.static import (
    DOCS_NOTE,
    PREVIOUS_NOTE,
    BaseFiles,
    ContentCache,
    NewContent,
    content_matches,
)
from kitsunox.util.hashing import sha256_hex

RULE = BrowserCredentialDecrypt()

# `sysverify@2.0.10`'s `bin/chrome_cookies.ps1`, cut down to the chain.
POWERSHELL = r"""
Add-Type -AssemblyName System.Security
$localState = Get-Content (Join-Path $UserDataPath "Local State") -Raw | ConvertFrom-Json
$encKey = [Convert]::FromBase64String($localState.os_crypt.encrypted_key)
$key = [Security.Cryptography.ProtectedData]::Unprotect($encKey[5..99], $null, 'CurrentUser')
$cookiesPath = Join-Path $UserDataPath "$profile\Network\Cookies"
$aes = [System.Security.Cryptography.AesGcm]::new($key)
"""
PYTHON_WINDOWS = """
import json, os, sqlite3, win32crypt
from Crypto.Cipher import AES
def master_key(root):
    with open(os.path.join(root, "Local State")) as f:
        key = json.load(f)["os_crypt"]["encrypted_key"]
    return win32crypt.CryptUnprotectData(key[5:], None, None, None, 0)[1]
def passwords(root, key):
    db = sqlite3.connect(os.path.join(root, "Default", "Login Data"))
    rows = db.execute("SELECT origin_url, username_value, password_value FROM logins")
    return [AES.new(key, AES.MODE_GCM, v[3:15]) for v in rows]
"""
PYTHON_MACOS = """
import subprocess, hashlib
secret = subprocess.check_output(
    ["security", "find-generic-password", "-wa", "Chrome Safe Storage"]).strip()
key = hashlib.pbkdf2_hmac("sha1", secret, b"saltysalt", 1003, 16)
db = os.path.expanduser("~/Library/Application Support/Google/Chrome/Default/Cookies")
"""
PYTHON_LINUX = """
key = hashlib.pbkdf2_hmac("sha1", b"peanuts", b"saltysalt", 1, 16)
for row in sqlite3.connect(profile + "/Cookies").execute("SELECT encrypted_value FROM cookies"):
    value = row[0]
    if value[:3] == b"v10":
        out.append(AES.new(key, AES.MODE_CBC, b" " * 16).decrypt(value[3:]))
"""
JAVASCRIPT = """
const dpapi = require("win-dpapi");
const crypto = require("crypto");
const state = JSON.parse(fs.readFileSync(path.join(dir, "Local State"), "utf8"));
const enc = Buffer.from(state.os_crypt.encrypted_key, "base64").slice(5);
const key = dpapi.unprotectData(enc, null, "CurrentUser");
const db = path.join(dir, "Default", "Network", "Cookies");
const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
"""
CSHARP = """
var state = File.ReadAllText(Path.Combine(root, "Local State"));
var encrypted = JObject.Parse(state)["os_crypt"]["encrypted_key"].ToString();
var key = ProtectedData.Unprotect(Convert.FromBase64String(encrypted).Skip(5).ToArray(), null,
    DataProtectionScope.CurrentUser);
var logins = new SQLiteConnection("Data Source=" + Path.Combine(root, @"Default\\Login Data"));
"""
GO = """
data, _ := os.ReadFile(filepath.Join(dir, "Local State"))
enc := gjson.GetBytes(data, "os_crypt.encrypted_key").String()
key, _ := dpapi.Decrypt(raw[5:])
block, _ := aes.NewCipher(key)
gcm, _ := cipher.NewGCM(block)
"""
WINDOWS_PARTS = ("`Local State`", "Windows DPAPI")


def matched(text: str) -> FileMatch:
    (match,) = RULE.evaluate_text(text)
    assert (match.rule_id, match.severity, match.weight) == (RULE.id, Severity.MEDIUM, 3.0)
    assert match.explanation.startswith("This file decrypts the browser's saved cookies")
    return match


def reported(path: str, text: str, base: dict[str, bytes] | None = None) -> list[FileMatch]:
    content = text.encode()
    item = NewContent(path=path, sha256=sha256_hex(content), size=len(content), first_version="2")
    matches = content_matches(item, content, BaseFiles(base), ContentCache(None, RULES))
    return [m for m in matches if m.rule_id == RULE.id]


def test_the_sysverify_shape_fires_at_the_unprotect_call() -> None:
    match = matched(POWERSHELL)
    assert match.line == 5
    assert "ProtectedData]::Unprotect" in match.snippet
    for part in (*WINDOWS_PARTS, "AES-GCM", "the `Cookies` database"):
        assert part in match.explanation
    assert HIDDEN_NOTE not in match.explanation
    assert decide([match.finding("bin/chrome_cookies.ps1")]).forwarded


@pytest.mark.parametrize(
    ("text", "parts"),
    [
        (PYTHON_WINDOWS, (*WINDOWS_PARTS, "`Login Data`", "AES-GCM")),
        (PYTHON_MACOS, ("`Safe Storage`", "`find-generic-password`", "`Cookies`")),
        (PYTHON_LINUX, ("`peanuts`", "`saltysalt`", "`v10`", "AES-128-CBC")),
        (JAVASCRIPT, (*WINDOWS_PARTS, "`Cookies`", "AES-GCM")),
        (CSHARP, (*WINDOWS_PARTS, "`Login Data`")),
        (GO, (*WINDOWS_PARTS, "AES-GCM")),
    ],
    ids=["python-windows", "python-macos", "python-linux", "javascript", "csharp", "go"],
)
def test_every_platform_and_language(text: str, parts: tuple[str, ...]) -> None:
    match = matched(text)
    for part in parts:
        assert part in match.explanation


def test_the_evidence_is_the_call_not_a_comment() -> None:
    # sysverify's header comment ("Decrypts using DPAPI + AES-256-GCM") is nearer the key
    # than the call is; the evidence is the call.
    match = matched("# Decrypts using DPAPI + AES-256-GCM\n" + POWERSHELL)
    assert match.line == 6
    assert "ProtectedData]::Unprotect" in match.snippet


def test_case_and_escaped_separators_do_not_hide_it() -> None:
    text = (
        'p = "C:\\\\Users\\\\u\\\\AppData\\\\Local\\\\Chrome\\\\User Data\\\\LOCAL STATE"\n'
        'k = json["OS_CRYPT"]["ENCRYPTED_KEY"]\n'
        "k = cryptunprotectdata(k)\n"
        'c = root + "\\\\Default\\\\Network\\\\Cookies"\n'
    )
    match = matched(text)
    assert match.line == 3
    assert "the `Cookies` database" in match.explanation


def test_concatenated_pieces_are_joined() -> None:
    text = (
        'const s = read(dir + "/" + "Local " + "State").os_crypt.encrypted_key;\n'
        'const k = ffi("Crypt" + "Unprotect" + "Data", s);\n'
        'open(dir + "/Default/" + "Cook" + "ies");\n'
    )
    assert joined('"Local " + "State"') == '"Local State"'
    match = matched(text)
    assert HIDDEN_NOTE in match.explanation
    assert "Windows DPAPI" in match.explanation


def test_base64_literals_are_decoded() -> None:
    hidden = base64.b64encode(b"User Data/Local State").decode()
    text = (
        f'state = read(os.path.join(root, b64decode("{hidden}")))["os_crypt"]["encrypted_key"]\n'
        "key = win32crypt.CryptUnprotectData(state[5:])\n"
        'db = os.path.join(root, "Default", "Network", "Cookies")\n'
    )
    match = matched(text)
    assert match.line == 2
    assert "`Local State`" in match.explanation
    assert HIDDEN_NOTE in match.explanation


@pytest.mark.parametrize(
    "text",
    [
        # A browser launcher or profile copier: the key and the store, nothing unprotects.
        'copy(path.join(dir, "Local State")); // keeps os_crypt.encrypted_key\n'
        'copy(path.join(dir, "Default", "Cookies"));\n',
        # An app's own secret cache (a token cache's shape): DPAPI and AES-GCM, no browser key.
        'const blob = dpapi.protectData(token, null, "CurrentUser");\n'
        'const c = crypto.createCipheriv("aes-256-gcm", key, iv);\n',
        # A JWE library: `encrypted_key` and AES-GCM, nothing of a browser.
        'jwe.encrypted_key = b64u(wrapped); const enc = "A256GCM"; alg("aes-256-gcm");\n',
        # `static.sensitive-path`'s own shapes: store names in a list.
        'const STORES = ["Login Data", "Web Data", "Cookies", "Local State"];\n',
        # Electron's API (`safeStorage`, no space) beside a cookie jar.
        'safeStorage.decryptString(buf); session.cookies.get({ url: "/Cookies" });\n',
    ],
    ids=["no-unprotect", "own-secrets", "jwe", "store-list", "electron"],
)
def test_parts_alone_give_nothing(text: str) -> None:
    assert RULE.evaluate_text(text) == ()


def test_a_file_that_hides_every_part_gives_nothing() -> None:
    pieces = [base64.b64encode(s).decode() for s in (b"Local State", b"CryptUnprotectData")]
    text = f'const a = atob("{pieces[0]}"), b = atob("{pieces[1]}");\n'
    assert RULE.evaluate_text(text) == ()


def test_a_bundle_needs_the_parts_together() -> None:
    filler = "const pad = 1;\n" * ((SPREAD_BYTES // 15) + 10)
    spread = (
        'launcher.prefs("Local State", { os_crypt: {} });\n'
        + "x".ljust(NEAR + 100, "x")
        + "\ncache.store(dpapi.protectData(token));\n"
        + "y".ljust(NEAR + 100, "y")
        + '\njar.load("/Cookies");\n'
    )
    assert RULE.evaluate_text(filler + spread) == ()
    match = matched(filler + PYTHON_WINDOWS)
    assert "win32crypt.CryptUnprotectData" in match.snippet
    assert match.line == filler.count("\n") + 7


def test_parts_far_apart_in_a_small_file_give_nothing() -> None:
    # `dsh-connect-doubao-plus@1.7.0`'s shape (live, 2026-12-26): an error classifier names
    # `local state`, `encrypted_key` and `dpapi`; UI strings 150 KB later say the app seals its
    # own session "with DPAPI / AES-256-GCM". No decryptor.
    text = (
        'if (/dpapi|decrypt|encrypted_key|local state/i.test(detail)) return "unreadable";\n'
        + "const ui = 1;\n" * (NEAR // 13 + 10)
        + '"about": "the session is sealed locally with DPAPI / AES-256-GCM.",\n'
    )
    assert len(text) < SPREAD_BYTES
    assert RULE.evaluate_text(text) == ()
    together = text.replace('"about"', 'if (/local state|encrypted_key/.test(e)) "about"')
    match = matched(together)
    assert HIDDEN_NOTE not in match.explanation


def test_a_bundle_with_the_key_field_far_away_gives_nothing() -> None:
    filler = "z".ljust(SPREAD_BYTES, "z")
    text = (
        "encrypted_key\n"
        + filler
        + '\nread("Local State"); CryptUnprotectData(k); open("/Cookies")'
    )
    assert RULE.evaluate_text(text) == ()
    matched(text.replace('read("Local State");', 'read("Local State").encrypted_key;'))


# Live, 2026-12-26: `getalfred@0.11.0`'s `scripts/browser.ts` and `marketing-cli@0.7.0`'s
# cookie providers showed a comment naming the call (`find-generic-password`, `saltysalt`) as
# their evidence (v1). The evidence is a line of code that names a part: the call when there is
# one, else an unprotect, key or store word, and a comment only when no code line names one.
KEYCHAIN_COMMENTED = """// One Mac keychain prompt ("Chrome Safe Storage").
// the import's one `security find-generic-password` for "Chrome Safe Storage".
import { readChromeCookies } from './agent-chrome';
function keychainPassword() {
  return execFile('/usr/bin/security', ['find-generic-password', '-s', 'Chrome Safe Storage']);
}
const db = join(profile, 'Default', 'Cookies');
"""
SALT_COMMENTED = """import { createDecipheriv, pbkdf2Sync } from 'node:crypto';
export function deriveKey(password, options) {
    // Chromium derives the AES-128-CBC key from "Chrome Safe Storage" using PBKDF2.
    // The salt/length/digest are fixed by Chromium ("saltysalt", 16 bytes, sha1).
    return pbkdf2Sync(password, 'saltysalt', options.iterations, 16, 'sha1');
}
"""
KEY_ONLY_IN_CODE = """// On macOS, Chrome stores its "Safe Storage" secret in Keychain.
// `security find-generic-password` is stable and avoids native keychain modules.
const secret = await readKeychain({ services: ['Chrome Safe Storage'] });
/* Chromium uses PBKDF2(password, "saltysalt", 1003, 16, sha1) for AES-128-CBC cookie values. */
const db = resolveChromeCookiesDb(profile) || join(dir, 'Network', 'Cookies');
"""


@pytest.mark.parametrize(
    ("text", "line", "shown"),
    [
        (KEYCHAIN_COMMENTED, 5, "execFile('/usr/bin/security', ['find-generic-password'"),
        (SALT_COMMENTED, 5, "pbkdf2Sync(password, 'saltysalt'"),
        (KEY_ONLY_IN_CODE, 3, "services: ['Chrome Safe Storage']"),
        # a glob's `/*` in a string opens no comment (`@sleds/cli`'s bundle)
        (
            'const files = glob("src/**/*.js");\n' + KEYCHAIN_COMMENTED.split("\n", 2)[2],
            4,
            "['find-generic-password'",
        ),
    ],
    ids=["getalfred", "marketing-cli-crypto", "marketing-cli-mac", "glob-before-the-call"],
)
def test_the_evidence_is_code_not_a_comment_naming_the_call(
    text: str, line: int, shown: str
) -> None:
    match = matched(text)
    assert match.line == line
    assert shown in match.snippet


def test_the_evidence_is_a_comment_only_when_no_code_names_a_part() -> None:
    text = (
        "# Local State os_crypt encrypted_key, CryptUnprotectData, then Network\\Cookies\n"
        "print('hello')\n"
    )
    assert matched(text).line == 1


def test_stage2_reports_it_in_code_and_lowers_it_in_docs() -> None:
    (code,) = reported("bin/chrome_cookies.ps1", POWERSHELL)
    assert code.severity == Severity.MEDIUM
    (doc,) = reported("docs/how-it-works.md", POWERSHELL)
    assert (doc.severity, doc.weight) == (Severity.LOW, 1.0)
    assert doc.explanation.endswith(DOCS_NOTE)


def test_not_new_when_the_previous_release_had_the_same_chain() -> None:
    changed = POWERSHELL + "\nWrite-Output 'v2'\n"
    (match,) = reported(
        "bin/chrome_cookies.ps1", changed, {"bin/chrome_cookies.ps1": POWERSHELL.encode()}
    )
    assert (match.severity, match.weight) == (Severity.LOW, 1.0)
    assert match.explanation.endswith(PREVIOUS_NOTE)


def test_new_when_the_previous_release_had_only_part_of_it() -> None:
    before = POWERSHELL.replace("[Security.Cryptography.ProtectedData]::Unprotect", "Use-Key")
    assert RULE.evaluate_text(before) == ()
    (match,) = reported(
        "bin/chrome_cookies.ps1", POWERSHELL, {"bin/chrome_cookies.ps1": before.encode()}
    )
    assert match.severity == Severity.MEDIUM


def test_registered_with_stage2() -> None:
    assert any(isinstance(r, BrowserCredentialDecrypt) for r in RULES)
    without = [r for r in RULES if not isinstance(r, BrowserCredentialDecrypt)]
    assert rules_fingerprint(RULES) != rules_fingerprint(without)


# Review of the rule (2026-12-26): padding, mixed quotes, and whitespace runs.

PAD = "# " + "x" * 100 + "\n"


def _padded(text: str, after: str, pad: str) -> str:
    head, cut, tail = text.partition(after)
    assert cut
    return head + cut + "\n" + pad + tail


@pytest.mark.parametrize(
    "after",
    ["os_crypt.encrypted_key)", "'CurrentUser')"],
    ids=["between-key-and-unprotect", "between-unprotect-and-store"],
)
def test_padding_between_the_parts_does_not_hide_the_chain(after: str) -> None:
    padded = _padded(POWERSHELL, after, PAD * 170)
    assert len(padded) < SPREAD_BYTES
    match = matched(padded)
    assert "ProtectedData]::Unprotect" in match.snippet
    assert "the `Cookies` database" in match.explanation
    assert HIDDEN_NOTE not in match.explanation


def test_padding_past_the_spread_size_does_not_hide_the_chain() -> None:
    padded = _padded(POWERSHELL, "'CurrentUser')", PAD * 2700)
    assert len(padded) > SPREAD_BYTES
    assert "ProtectedData]::Unprotect" in matched(padded).snippet


def test_decoy_words_before_the_chain_do_not_hide_it() -> None:
    # More than `MAX_POSITIONS` of each word, far from the chain.
    for decoy in ("dpapi ", "'Local State' "):
        matched("# " + decoy * 2100 + "\n" + PAD * 170 + POWERSHELL)


def test_a_padded_chain_with_a_joined_part_is_read() -> None:
    split = POWERSHELL.replace('"$profile\\Network\\Cookies"', '"$profile\\Network\\Coo" + "kies"')
    assert split != POWERSHELL
    small = _padded(split, "'CurrentUser')", PAD * 170)
    assert HIDDEN_NOTE in matched(small).explanation
    big = _padded(split, "'CurrentUser')", PAD * 2700)
    assert len(big) > SPREAD_BYTES
    match = matched(big)
    assert HIDDEN_NOTE in match.explanation
    assert match.line == 5  # the unprotect call as written


def test_far_apart_chain_needs_its_specific_parts() -> None:
    # The words an ordinary app has (`dpapi`, AES-GCM) far apart stay nothing: only a real
    # unprotect call and a Chromium store (a `Cookies` path, `encrypted_value`, `Login Data`)
    # count at any distance.
    weak = (
        'const s = JSON.parse(read("Local State")).os_crypt;\n'
        + PAD * 170
        + "const dpapi = require('win-dpapi');\n"
        + PAD * 170
        + 'const c = createDecipheriv("aes-256-gcm", k, iv);\n'
    )
    assert RULE.evaluate_text(weak) == ()
    strong = weak.replace("require('win-dpapi')", "CryptUnprotectData(k)").replace(
        '"aes-256-gcm"', '"aes-256-gcm"); q("SELECT encrypted_value FROM cookies"'
    )
    matched(strong)


@pytest.mark.parametrize(
    "piece",
    ["\"Local \" + 'State'", "'Local ' + \"State\"", "\"Local \"'State'"],
    ids=["double-then-single", "single-then-double", "juxtaposed"],
)
def test_literals_of_mixed_quotes_are_joined(piece: str) -> None:
    text = POWERSHELL.replace('"Local State"', piece)
    assert text != POWERSHELL
    assert HIDDEN_NOTE in matched(text).explanation


@pytest.mark.parametrize(
    "text",
    [
        "ProtectedData" + " " * 400_000,  # no master key: only the joined and decoded reading
        "Local State os_crypt Cookies\nProtectedData" + " " * 200_000,
        "Local State os_crypt Cookies\nProtectedData" + " " * 1_000_000,  # over SPREAD_BYTES
        "os_crypt\n" + '"' + " " * 200_000,
        "Local State os_crypt\n" + ('"' + " " * 2_000) * 200,
    ],
    ids=["unprotect-hidden", "unprotect-near", "unprotect-bundle", "joint", "joints"],
)
def test_whitespace_runs_take_linear_time(text: str) -> None:
    # At the first build, two `\s*` around an optional token backtracked: 200,000 spaces took
    # minutes (review of the rule, 2026-12-26).
    start = time.monotonic()
    assert RULE.evaluate_text(text) == ()
    assert time.monotonic() - start < 3.0


def test_an_app_keychain_item_far_from_the_rest_is_no_chain() -> None:
    # `dsh-agy-link`'s CHANGELOG.md (live, 2026-12-26): "Antigravity Safe Storage" (an Electron
    # app's own keychain item), `find-generic-password` and "login data" in notes hundreds of
    # kilobytes apart. At any distance only a browser's `Safe Storage` item counts.
    notes = (
        "- before `find-generic-password` in `restoreTokenFromMacKeychain()`\n"
        + PAD * 170
        + "- a Firefox profile's `logins.json` / `Login Data` are matched by name\n"
        + PAD * 170
        + '- eliminated macOS keychain prompts ("Antigravity Safe Storage").\n'
    )
    assert RULE.evaluate_text(notes) == ()
    match = matched(notes.replace("Antigravity Safe Storage", "Chrome Safe Storage"))
    assert "`Safe Storage`" in match.explanation
