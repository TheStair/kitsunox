"""javascript-obfuscator's string array, whatever its names are (decision 0060).

The tool takes a file's strings out into one array and puts a lookup by number where each was.
Its `identifierNamesGenerator` option names what it writes `_0x1a2b3c` (the default), `a`, `b`,
`a0b` (`mangled`) or words of the author's (`dictionary`), so names say nothing; three parts
stay the same:

- **the array's function**, which replaces itself by one that returns the array:
  `function c(){const Z=['...'];c=function(){return Z;};return c();}`;
- **the lookup**, which takes a constant from its first argument and reads that array at the
  result: `a=a-0x1ac;const e=c();let f=e[a];`;
- **the rotation**, which moves the array's first string to its end until a sum of `parseInt`s of
  looked-up strings, each divided by a constant, comes out right: `while(!![]){try{const
  h=parseInt(M(0x221))/0x1+...;if(h===f)break;else g['push'](g['shift']());}catch(i){...}}`.

`string_array` asks for two of the three, the lookup only with a function the first part found.
Each is also read as terser and esbuild rewrite it (`for(;;)try{`, decimal numbers, `e[t-=302]`,
`return(c=()=>Z)()`). A minifier, or a function that replaces itself to compute something once,
has one part at most. Every quantifier is bounded or possessive, and what is searched around a
part is a window: the time is linear in the text.
"""

from __future__ import annotations

import base64
import itertools
import re
from dataclasses import dataclass
from typing import Final

MAX_NAMES: Final = 64  # self-replacing functions whose lookup is looked for
MAX_CALLS: Final = 2_000  # of them, `x=NAME()`, over the whole text
MIN_TERMS: Final = 3  # `parseInt(...)/N` of one sum
MAX_GAP: Final = 60  # characters between two terms of a sum
BEFORE: Final = 160  # characters read before a part, and after it
AFTER: Final = 320
MAX_SHOWN: Final = 6  # hidden strings `telling` returns
MAX_TEXT: Final = 100  # characters of one it shows
MAX_STRINGS: Final = 20_000  # of one array `telling` reads
MAX_STRING: Final = 2_000  # characters of one

_NAME: Final = r"[\w$]{1,60}+"
_NUMBER: Final = r"[-+(\s]{0,8}+\d"  # a number, or the start of constant arithmetic
# `c=function(){return Z;};return c()`, `return(c=()=>Z)()`, `return c=function(){return Z},c()`:
# the function that returns the array and the call after it, each search starting at a fixed word
# (one that starts at a name is tried at every name of the text), then what it is given to.
_AGAIN: Final = (
    rf"\s{{0,9}}+(?:\)\s{{0,9}}+\(|[;,]?+\s{{0,99}}+(?:return\s{{1,9}}+)?+({_NAME})\s{{0,9}}+\()"
    r"\s{0,9}+\)"
)
_RETURNS: Final = (
    re.compile(
        r"function\s{0,9}+\(\s{0,9}+\)\s{0,9}+\{\s{0,99}+return\s{1,9}+"
        rf"{_NAME}\s{{0,9}}+;?+\s{{0,99}}+\}}{_AGAIN}"
    ),
    re.compile(rf"=>\s{{0,9}}+{_NAME}{_AGAIN}"),
)
_GIVEN_TO: Final = re.compile(
    rf"(?<![\w$.])({_NAME})\s{{0,9}}+=\s{{0,9}}+(?:\(\s{{0,9}}+\)\s{{0,9}}+)?+\Z"
)
MAX_OWNER: Final = 120  # characters before the function that hold what it is given to
_TERM: Final = re.compile(
    rf"\bparseInt\(\s{{0,9}}+[\w$.]{{1,60}}+\([^;{{}}]{{1,80}}?\)\s{{0,9}}+\)\s{{0,9}}+/{_NUMBER}"
)
_TRY: Final = re.compile(r"\btry\s{0,99}+\{")
_ESCAPED: Final = r"(?:\\x[0-9a-fA-F]{2}|\\u00[0-9a-fA-F]{2})"
_PUSH_SHIFT: Final = re.compile(
    rf"(?<![\w$.])({_NAME})(?:\.push|\[\s{{0,9}}+['\"](?:push|{_ESCAPED}{{4}})['\"]\s{{0,9}}+\])"
    rf"\(\s{{0,9}}+\1(?:\.shift|\[\s{{0,9}}+['\"](?:shift|{_ESCAPED}{{5}})['\"]\s{{0,9}}+\])\(\)"
)
# The closing quote is optional, so that a run without one is read once, not from every quote.
_QUOTED: Final = re.compile(r"'((?:[^'\\\n]|\\.)*+)'?+|\"((?:[^\"\\\n]|\\.)*+)\"?+")
_HEX: Final = re.compile(r"\\x([0-9a-fA-F]{2})")
_TELLING: Final = re.compile(
    r"(?:https?|wss?)://|\.php\b|\bchild_process\b|\bpowershell\b|\bcmd\.exe\b|/bin/(?:ba)?sh\b"
    r"|\bcurl\b|\.npmrc\b|\.ssh\b|\bid_rsa\b|\bwebhook|(?<![\d.])\d{1,3}(?:[.,]\s?\d{1,3}){3}(?![\d.])"
)
_TO_STANDARD: Final = str.maketrans(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
)
_ALPHABET: Final = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/"
_ESCAPED_ALPHABET: Final = "".join(f"\\x{ord(c):02x}" for c in _ALPHABET)


@dataclass(frozen=True, slots=True)
class StringArray:
    """Where one was found, as offsets: its first part, and the array."""

    start: int
    end: int
    array: tuple[int, int]  # from the array's function's start to where it replaces itself


def string_array(text: str) -> StringArray | None:
    """The string array of `text` when at least two of its three parts are there (module
    docstring), or None."""
    arrays = _arrays(text)
    if not arrays:
        return None  # a rotation and a lookup alone: the lookup is told by the array's name
    rotation = _rotation(text)
    lookup = _lookup(text, arrays)
    if rotation is None and lookup is None:
        return None
    name = lookup[0] if lookup else next(iter(arrays))
    spans = [arrays[name], *([lookup[1]] if lookup else []), *([rotation] if rotation else [])]
    first = min(spans)
    end = arrays[name][0]
    begins = text.rfind(f"function {name}(", 0, end)
    return StringArray(first[0], first[1], (begins if begins >= 0 else end, end))


def telling(text: str, found: StringArray) -> list[str]:
    """What the array hides that says where code connects or what it runs: at most `MAX_SHOWN`
    strings, sorted. The strings as they are written, or in the tool's base64 (its alphabet has
    the small letters first). Its third encoding, RC4 with a key at each lookup, is not read, and
    neither is the order: which string goes where needs the rotation's sum."""
    base64s = _ALPHABET in text or _ESCAPED_ALPHABET in text
    out = set()
    strings = _QUOTED.finditer(text, *found.array)
    for match in itertools.islice(strings, MAX_STRINGS):
        value = match[1] or match[2] or ""
        if not value or len(value) > MAX_STRING:
            continue
        value = _HEX.sub(lambda m: chr(int(m[1], 16)), value)
        read = _base64(value) if base64s else value
        if read is not None and read.isprintable() and _TELLING.search(read):
            out.add(read[:MAX_TEXT])
    return sorted(out)[:MAX_SHOWN]


def _base64(value: str) -> str | None:
    value = value.translate(_TO_STANDARD)
    try:
        return base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode()
    except ValueError:  # `binascii.Error` and `UnicodeDecodeError` are both
        return None


def _arrays(text: str) -> dict[str, tuple[int, int]]:
    """The functions of `text` that replace themselves by one that returns a value they hold."""
    out: dict[str, tuple[int, int]] = {}
    for pattern in _RETURNS:
        for match in pattern.finditer(text):
            before = max(0, match.start() - MAX_OWNER)
            owner = _GIVEN_TO.search(text[before : match.start()])
            if owner is None or match[1] not in (None, owner[1]):
                continue
            out.setdefault(owner[1], (before + owner.start(), match.end()))
            if len(out) >= MAX_NAMES:
                return out
    return out


_CALLED: Final = re.compile(rf"(?<![\w$.])({_NAME})\s{{0,9}}+=\s{{0,9}}+({_NAME})\(\s{{0,9}}+\)")
_LESS: Final = re.compile(rf"(?<![\w$.])({_NAME})(?:=\1-|-=){_NUMBER}")


def _lookup(text: str, arrays: dict[str, tuple[int, int]]) -> tuple[str, tuple[int, int]] | None:
    """Which of `arrays` is read at a number less a constant, and where."""
    calls = 0
    for match in _CALLED.finditer(text):
        if match[2] not in arrays:
            continue
        window = "".join(text[max(0, match.start() - BEFORE) : match.end() + AFTER].split())
        for less in _LESS.finditer(window):
            if f"{match[1]}[{less[1]}]" in window or f"{match[1]}[{less[0][:-1]}" in window:
                return match[2], match.span()
        calls += 1
        if calls >= MAX_CALLS:
            break
    return None


def _rotation(text: str) -> tuple[int, int] | None:
    """Where a sum of `parseInt(f(..))/N` is tried in a loop that moves an array's first item to
    its end."""
    if "parseInt(" not in text:
        return None
    start = end = terms = 0
    for match in _TERM.finditer(text):
        if terms and match.start() - end <= MAX_GAP:
            terms, end = terms + 1, match.end()
            continue
        if terms >= MIN_TERMS and _turns(text, start, end):
            return start, end
        start, end, terms = match.start(), match.end(), 1
    return (start, end) if terms >= MIN_TERMS and _turns(text, start, end) else None


def _turns(text: str, start: int, end: int) -> bool:
    """Whether the sum from `start` to `end` is in a `try`, and `x.push(x.shift())` follows."""
    return bool(
        _TRY.search(text, max(0, start - BEFORE), start)
        and _PUSH_SHIFT.search(text, end, end + AFTER)
    )
