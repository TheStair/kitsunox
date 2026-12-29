"""Inert stand-ins for the files decision 0048 is about: program headers with no code behind
them, one-pixel PNGs and SVGs that carry either. Nothing here can run."""

import base64
import hashlib
import struct
import zlib


def noise(size: int, seed: bytes = b"noise") -> bytes:
    """`size` random-looking bytes, the same every time."""
    return hashlib.shake_256(seed).digest(size)


def pe(padding: int = 0) -> bytes:
    """A PE's headers only: `MZ`, `PE\\0\\0`, one section, an optional header's magic."""
    dos = b"MZ" + bytes(58) + struct.pack("<I", 0x80) + bytes(64)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    return dos + b"PE\x00\x00" + coff + b"\x0b\x02" + bytes(0xEE) + noise(padding)


def elf(kind: int = 2) -> bytes:
    return b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHI", kind, 0x3E, 1) + bytes(40)


def macho(kind: int = 2) -> bytes:
    return b"\xcf\xfa\xed\xfe" + struct.pack("<III", 0x0100000C, 0, kind) + bytes(16)


def png(size: int = 0) -> bytes:
    """A valid one-pixel PNG, with a private chunk of `size` bytes when one is asked for."""

    def chunk(name: bytes, body: bytes) -> bytes:
        return (
            struct.pack(">I", len(body)) + name + body + struct.pack(">I", zlib.crc32(name + body))
        )

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
        + (chunk(b"prVt", noise(size)) if size else b"")
        + chunk(b"IDAT", zlib.compress(b"\x00\x00"))
        + chunk(b"IEND", b"")
    )


def svg_with_image(image: bytes, mime: str = "image/png") -> bytes:
    """`termtint`'s shape: an SVG whose one image is a base64 `data:` URI."""
    return (
        b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1">\n<image href="data:'
        + mime.encode()
        + b";base64,"
        + base64.b64encode(image)
        + b'"/>\n</svg>\n'
    )


def svg_with_metadata(attributes: str, data: bytes) -> bytes:
    """`raster-svg`'s shape: an SVG whose `<metadata>` holds base64."""
    return (
        b'<svg xmlns="http://www.w3.org/2000/svg">\n<metadata '
        + attributes.encode()
        + b">"
        + base64.b64encode(data)
        + b"</metadata>\n</svg>\n"
    )
