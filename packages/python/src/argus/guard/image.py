"""Uploaded-image validation and sanitization.

``scan_and_sanitize_image`` runs four steps:

1. Identify the file by its magic bytes, never by its name: only real JPEG, PNG and WebP
   are allowed. Executables, scripts, SVG, archives and everything else are rejected,
   whatever their extension or declared MIME type says.
2. Walk the file's structure (JPEG segments, PNG chunks, WebP RIFF chunks) to find where
   the image really ends, what metadata it carries and whether anything is hidden in it:
   data after the end of the image, embedded archives or executables, scripts or markup in
   metadata, oversized metadata, broken chunks, and decompression bombs.
3. Strip every metadata block (EXIF, GPS, XMP, IPTC, ICC, comments, text chunks) and any
   trailing data.
4. Re-encode the pixels into a fresh file when Pillow is installed
   (``pip install argus-scan[image]``). Without Pillow the structurally stripped file is
   returned instead and ``reencoded`` is False.

Nothing here executes or renders the image before it has passed steps 1 and 2.
"""

from __future__ import annotations

import io
import os
import re
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any, Literal

from argus.guard.common import Strictness, check_strictness

MIME = {"jpeg": "image/jpeg", "png": "image/png", "webp": "image/webp"}
_EXT = {
    ".jpg": "jpeg",
    ".jpeg": "jpeg",
    ".jpe": "jpeg",
    ".jfif": "jpeg",
    ".png": "png",
    ".webp": "webp",
}
_DANGEROUS_EXT = {
    "php", "php3", "php4", "php5", "phtml", "phar", "asp", "aspx", "ashx", "jsp", "jspx", "cgi", "pl",
    "py", "rb", "sh", "bash", "exe", "dll", "bat", "cmd", "com", "scr", "msi", "ps1", "vbs", "js", "mjs",
    "html", "htm", "xhtml", "svg", "svgz", "xml", "swf", "jar", "war", "hta",
}  # fmt: skip

MAX_BYTES = 25 * 1024 * 1024
MAX_PIXELS = {"low": 100_000_000, "medium": 50_000_000, "high": 25_000_000}
MAX_METADATA_BYTES = {"low": 1024 * 1024, "medium": 256 * 1024, "high": 64 * 1024}

# Signatures that should never be inside an image's metadata or after its end.
_BINARY_SIGNATURES: tuple[tuple[bytes, str, str], ...] = (
    (b"PK\x03\x04", "appended_archive", "a ZIP archive"),
    (b"PK\x05\x06", "appended_archive", "a ZIP archive directory"),
    (b"Rar!\x1a\x07", "appended_archive", "a RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "appended_archive", "a 7-Zip archive"),
    (b"This program cannot be run in DOS mode", "embedded_executable", "a Windows executable"),
    (b"\x7fELF", "embedded_executable", "an ELF executable"),
    (b"%PDF-", "polyglot", "a PDF document"),
)
_TEXT_SIGNATURES = re.compile(
    rb"<\s*script|<\?php|<\?=|<%[=@]?\s|javascript\s*:|vbscript\s*:|<\s*html|<\s*svg|<!doctype\s+html|"
    rb"<\s*iframe|<\s*object|<\s*embed|\bon(error|load|mouseover)\s*=|\beval\s*\(|\bbase64_decode\s*\(|"
    rb"\b(system|exec|passthru|shell_exec|assert)\s*\(\s*\$|#!\s*/(usr/)?bin/|powershell(\.exe)?\s+-",
    re.IGNORECASE,
)


class _Malformed(Exception):
    pass


@dataclass
class ImageThreat:
    type: str
    detail: str
    blocking: bool
    offset: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"type": self.type, "detail": self.detail, "blocking": self.blocking}
        if self.offset is not None:
            out["offset"] = self.offset
        return out


@dataclass
class ImageScanResult:
    safe: bool
    format: str | None
    mime_type: str | None
    reason: str
    width: int | None = None
    height: int | None = None
    threats: list[ImageThreat] = field(default_factory=list)
    metadata_found: list[str] = field(default_factory=list)
    metadata_removed: list[str] = field(default_factory=list)
    sanitized: bytes | None = None
    reencoded: bool = False
    original_size: int = 0

    def to_dict(self) -> dict[str, Any]:
        """JSON-ready summary. The sanitized bytes are left out; use ``.sanitized``."""
        return {
            "safe": self.safe,
            "format": self.format,
            "mimeType": self.mime_type,
            "reason": self.reason,
            "width": self.width,
            "height": self.height,
            "threats": [t.to_dict() for t in self.threats],
            "metadataFound": self.metadata_found,
            "metadataRemoved": self.metadata_removed,
            "reencoded": self.reencoded,
            "originalSize": self.original_size,
            "sanitizedSize": len(self.sanitized) if self.sanitized is not None else None,
        }


@dataclass
class _Meta:
    kind: str
    offset: int
    payload: bytes


@dataclass
class _Parsed:
    end: int
    stripped: bytes
    width: int | None = None
    height: int | None = None
    meta: list[_Meta] = field(default_factory=list)
    lossless: bool = False
    animated: bool = False
    warnings: list[ImageThreat] = field(default_factory=list)


# ── identification ───────────────────────────────────────────────────────────
def sniff(data: bytes) -> str:
    """Name what ``data`` really is, from its first bytes."""
    head = data[:64]
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
        return "webp"
    checks = (
        (b"MZ", "a Windows executable"),
        (b"\x7fELF", "an ELF executable"),
        (b"\xcf\xfa\xed\xfe", "a Mach-O executable"),
        (b"\xfe\xed\xfa", "a Mach-O executable"),
        (b"\xca\xfe\xba\xbe", "a Java class or Mach-O file"),
        (b"PK\x03\x04", "a ZIP archive"),
        (b"Rar!", "a RAR archive"),
        (b"7z\xbc\xaf", "a 7-Zip archive"),
        (b"\x1f\x8b", "a gzip file"),
        (b"%PDF", "a PDF document"),
        (b"GIF8", "a GIF image (not allowed)"),
        (b"BM", "a BMP image (not allowed)"),
        (b"II*\x00", "a TIFF image (not allowed)"),
        (b"MM\x00*", "a TIFF image (not allowed)"),
        (b"#!", "a script"),
    )
    for magic, name in checks:
        if head.startswith(magic):
            return name
    if head[4:12] in (b"ftypheic", b"ftypheix", b"ftypavif", b"ftypmif1"):
        return "a HEIC/AVIF image (not allowed)"
    text = head.lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if text.startswith((b"<svg", b"<?xml")) or b"<svg" in data[:1024].lower():
        return "an SVG or XML document"
    if text.startswith((b"<!doctype", b"<html", b"<script", b"<?php", b"<%")):
        return "an HTML page or script"
    return "an unknown file type"


def _u16(b: bytes, o: int, le: bool = False) -> int:
    return int(struct.unpack_from("<H" if le else ">H", b, o)[0])


def _u32(b: bytes, o: int, le: bool = False) -> int:
    return int(struct.unpack_from("<I" if le else ">I", b, o)[0])


def _tiff_has_gps(blob: bytes) -> bool:
    """True if an EXIF/TIFF block points to a GPS IFD (tag 0x8825)."""
    if blob.startswith(b"Exif\x00\x00"):
        blob = blob[6:]
    if len(blob) < 8 or blob[:2] not in (b"II", b"MM"):
        return False
    le = blob[:2] == b"II"
    try:
        ifd = _u32(blob, 4, le)
        count = _u16(blob, ifd, le)
        for k in range(min(count, 512)):
            if _u16(blob, ifd + 2 + 12 * k, le) == 0x8825:
                return True
    except struct.error:
        return False
    return False


# ── format walkers ───────────────────────────────────────────────────────────
def _parse_jpeg(data: bytes) -> _Parsed:
    out = bytearray(b"\xff\xd8")
    parsed = _Parsed(end=0, stripped=b"")
    i = 2
    n = len(data)
    while i < n:
        if data[i] != 0xFF:
            raise _Malformed(f"expected a JPEG marker at byte {i}")
        while i < n and data[i] == 0xFF:
            i += 1
        if i >= n:
            break
        marker = data[i]
        start = i - 1
        i += 1
        if marker == 0xD9:  # end of image
            out += b"\xff\xd9"
            parsed.end = i
            parsed.stripped = bytes(out)
            return parsed
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:
            out += bytes((0xFF, marker))
            continue
        if i + 2 > n:
            raise _Malformed("JPEG segment header is cut off")
        length = _u16(data, i)
        if length < 2 or i + length > n:
            raise _Malformed(f"JPEG segment at byte {start} runs past the end of the file")
        payload = data[i + 2 : i + length]
        segment = bytes((0xFF, marker)) + data[i : i + length]
        i += length

        if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC) and len(payload) >= 5:
            parsed.height, parsed.width = _u16(payload, 1), _u16(payload, 3)
        kind: str | None = None
        if marker == 0xE0 and not payload.startswith(b"JFIF\x00"):
            kind = "APP0"
        elif marker == 0xE1:
            kind = (
                "EXIF"
                if payload.startswith(b"Exif\x00")
                else "XMP"
                if b"adobe" in payload[:64].lower()
                else "APP1"
            )
        elif marker == 0xE2:
            kind = "ICC" if payload.startswith(b"ICC_PROFILE") else "APP2"
        elif marker == 0xED:
            kind = "IPTC"
        elif 0xE3 <= marker <= 0xEF and not (marker == 0xEE and payload.startswith(b"Adobe")):
            kind = (
                f"APP{marker - 0xE0}"  # Adobe APP14 stays: it tells decoders the colour transform
            )
        elif marker == 0xFE:
            kind = "COMMENT"
        if kind:
            parsed.meta.append(_Meta(kind, start, payload))
            if kind == "EXIF" and _tiff_has_gps(payload):
                parsed.meta.append(_Meta("GPS", start, b""))
        else:
            out += segment

        if marker == 0xDA:  # entropy-coded data runs until the next real marker
            j = i
            while True:
                j = data.find(b"\xff", j)
                if j < 0 or j + 1 >= n:
                    raise _Malformed("JPEG image data has no end-of-image marker")
                nxt = data[j + 1]
                if nxt == 0x00 or 0xD0 <= nxt <= 0xD7:
                    j += 2
                elif nxt == 0xFF:
                    j += 1
                else:
                    break
            out += data[i:j]
            i = j
    raise _Malformed("JPEG has no end-of-image marker")


_PNG_KEEP = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"sBIT", b"pHYs", b"bKGD", b"acTL", b"fcTL", b"fdAT"}  # fmt: skip
_PNG_META = {
    b"tEXt": "TEXT",
    b"zTXt": "TEXT",
    b"iTXt": "TEXT",
    b"eXIf": "EXIF",
    b"iCCP": "ICC",
    b"tIME": "TIMESTAMP",
}


def _parse_png(data: bytes) -> _Parsed:
    out = bytearray(data[:8])
    parsed = _Parsed(end=0, stripped=b"")
    i = 8
    n = len(data)
    first = True
    while True:
        if i + 12 > n:
            raise _Malformed("PNG ends without an IEND chunk")
        length = _u32(data, i)
        ctype = data[i + 4 : i + 8]
        if i + 12 + length > n:
            raise _Malformed(f"PNG chunk {ctype!r} at byte {i} runs past the end of the file")
        body = data[i + 8 : i + 8 + length]
        crc = _u32(data, i + 8 + length)
        if zlib.crc32(ctype + body) & 0xFFFFFFFF != crc:
            raise _Malformed(f"PNG chunk {ctype.decode('latin-1')} at byte {i} has a bad checksum")
        if first:
            if ctype != b"IHDR" or length < 8:
                raise _Malformed("PNG does not start with an IHDR chunk")
            parsed.width, parsed.height = _u32(body, 0), _u32(body, 4)
            first = False
        chunk = data[i : i + 12 + length]
        if ctype == b"acTL":
            parsed.animated = True
        if ctype in _PNG_KEEP:
            out += chunk
        elif ctype in _PNG_META:
            kind = _PNG_META[ctype]
            if ctype == b"iTXt" and body.startswith(b"XML:com.adobe.xmp"):
                kind = "XMP"
            parsed.meta.append(_Meta(kind, i, body))
            if kind == "EXIF" and _tiff_has_gps(body):
                parsed.meta.append(_Meta("GPS", i, b""))
        elif ctype[0:1].isupper():
            raise _Malformed(f"PNG has an unknown critical chunk {ctype.decode('latin-1')!r}")
        else:
            parsed.meta.append(_Meta("UNKNOWN_CHUNK", i, body))
        i += 12 + length
        if ctype == b"IEND":
            parsed.end = i
            parsed.stripped = bytes(out)
            return parsed


def _parse_webp(data: bytes) -> _Parsed:
    if len(data) < 20:
        raise _Malformed("WebP file is too short")
    end = 8 + _u32(data, 4, le=True)
    if end > len(data):
        raise _Malformed("WebP RIFF size is larger than the file")
    parsed = _Parsed(end=end, stripped=b"")
    body = bytearray()
    vp8x_at: int | None = None
    i = 12
    while i < end:
        if i + 8 > end:
            raise _Malformed("WebP chunk header is cut off")
        fourcc = data[i : i + 4]
        size = _u32(data, i + 4, le=True)
        padded = size + (size & 1)
        if i + 8 + padded > end:
            raise _Malformed(f"WebP chunk {fourcc!r} at byte {i} runs past the end of the image")
        payload = data[i + 8 : i + 8 + size]
        chunk = data[i : i + 8 + padded]
        if fourcc == b"VP8X" and size >= 10:
            vp8x_at = len(body)
            parsed.width = 1 + int.from_bytes(payload[4:7], "little")
            parsed.height = 1 + int.from_bytes(payload[7:10], "little")
            parsed.animated = bool(payload[0] & 0x02)
            body += chunk
        elif fourcc == b"VP8 " and size >= 10:
            if parsed.width is None:
                parsed.width = _u16(payload, 6, le=True) & 0x3FFF
                parsed.height = _u16(payload, 8, le=True) & 0x3FFF
            body += chunk
        elif fourcc == b"VP8L" and size >= 5:
            parsed.lossless = True
            if parsed.width is None:
                bits = _u32(payload, 1, le=True)
                parsed.width = (bits & 0x3FFF) + 1
                parsed.height = ((bits >> 14) & 0x3FFF) + 1
            body += chunk
        elif fourcc in (b"ALPH", b"ANIM", b"ANMF"):
            body += chunk
        elif fourcc in (b"EXIF", b"XMP ", b"ICCP"):
            kind = {b"EXIF": "EXIF", b"XMP ": "XMP", b"ICCP": "ICC"}[fourcc]
            parsed.meta.append(_Meta(kind, i, payload))
            if kind == "EXIF" and _tiff_has_gps(payload):
                parsed.meta.append(_Meta("GPS", i, b""))
        else:
            parsed.meta.append(_Meta("UNKNOWN_CHUNK", i, payload))
        i += 8 + padded
    if vp8x_at is not None:
        body[vp8x_at + 8] &= ~(0x20 | 0x08 | 0x04) & 0xFF  # no ICC, EXIF or XMP any more
    parsed.stripped = b"RIFF" + struct.pack("<I", len(body) + 4) + b"WEBP" + bytes(body)
    return parsed


_PARSERS = {"jpeg": _parse_jpeg, "png": _parse_png, "webp": _parse_webp}


# ── payload checks ───────────────────────────────────────────────────────────
def _payload_threats(
    region: bytes, base: int, where: str, binary: bool = True
) -> list[tuple[str, str, int]]:
    found: list[tuple[str, str, int]] = []
    if binary:
        for magic, kind, name in _BINARY_SIGNATURES:
            at = region.find(magic)
            if at >= 0:
                found.append((kind, f"{name} hidden {where}", base + at))
    m = _TEXT_SIGNATURES.search(region)
    if m:
        snippet = m.group(0).decode("latin-1", "replace").strip()
        found.append(
            ("embedded_script", f"script or markup ({snippet!r}) hidden {where}", base + m.start())
        )
    return found


def _reencode(data: bytes, fmt: str, parsed: _Parsed, max_pixels: int) -> bytes:
    from PIL import Image, ImageOps

    Image.MAX_IMAGE_PIXELS = max(max_pixels, 1)
    with Image.open(io.BytesIO(data)) as src:
        src.load()
        frames = getattr(src, "n_frames", 1)
        if frames > 1 and fmt in ("png", "webp"):
            image = src.copy()
            image.info = {}
            buf = io.BytesIO()
            image.save(buf, format=fmt.upper(), save_all=True, lossless=parsed.lossless)
            return buf.getvalue()
        image = (
            ImageOps.exif_transpose(src) or src.copy()
        )  # bake in the EXIF rotation before dropping EXIF
    image.info = {}
    buf = io.BytesIO()
    if fmt == "jpeg":
        if image.mode not in ("RGB", "L", "CMYK"):
            image = image.convert("RGB")
        image.save(buf, format="JPEG", quality=92, optimize=True)
    elif fmt == "png":
        image.save(buf, format="PNG", optimize=True)
    else:
        image.save(buf, format="WEBP", lossless=parsed.lossless, quality=90)
    return buf.getvalue()


def pillow_available() -> bool:
    try:
        import PIL  # noqa: F401
    except ImportError:
        return False
    return True


def scan_and_sanitize_image(
    data: bytes,
    strictness: Strictness = "medium",
    *,
    filename: str | None = None,
    declared_mime_type: str | None = None,
    reencode: Literal["auto"] | bool = "auto",
    max_bytes: int = MAX_BYTES,
    max_pixels: int | None = None,
    max_metadata_bytes: int | None = None,
    allowed_formats: tuple[str, ...] = ("jpeg", "png", "webp"),
) -> ImageScanResult:
    """Validate an uploaded image and return a metadata-free copy.

    ``result.safe`` is False and ``result.sanitized`` is None when the file must be
    rejected. ``reencode=True`` requires Pillow; ``"auto"`` uses it when installed.
    """
    check_strictness(strictness)
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes")
    data = bytes(data)
    max_pixels = max_pixels if max_pixels is not None else MAX_PIXELS[strictness]
    max_meta = (
        max_metadata_bytes if max_metadata_bytes is not None else MAX_METADATA_BYTES[strictness]
    )
    strict = strictness != "low"
    threats: list[ImageThreat] = []

    def reject(
        kind: str, detail: str, fmt: str | None = None, offset: int | None = None
    ) -> ImageScanResult:
        threats.append(ImageThreat(kind, detail, True, offset))
        return ImageScanResult(
            False, fmt, MIME.get(fmt or ""), detail, threats=threats, original_size=len(data)
        )

    if not data:
        return reject("empty_file", "The file is empty.")
    if len(data) > max_bytes:
        return reject(
            "file_too_large", f"The file is {len(data):,} bytes; the limit is {max_bytes:,}."
        )

    fmt = sniff(data)
    if fmt not in allowed_formats:
        what = (
            fmt
            if fmt not in MIME
            else f"a {fmt.upper()} image, which is not in the allowed formats"
        )
        return reject("disallowed_format", f"The file is {what}, not a JPEG, PNG or WebP image.")

    # Name and declared type versus the real content.
    if filename:
        base = os.path.basename(filename).lower()
        parts = base.split(".")
        ext = "." + parts[-1] if len(parts) > 1 else ""
        inner = set(parts[1:-1])
        if ext and ext[1:] in _DANGEROUS_EXT:
            threats.append(
                ImageThreat(
                    "suspicious_extension",
                    f"The name {filename!r} ends in {ext}, which a server may execute or render.",
                    strict,
                )
            )
        elif inner & _DANGEROUS_EXT:
            threats.append(
                ImageThreat(
                    "double_extension",
                    f"The name {filename!r} hides a {sorted(inner & _DANGEROUS_EXT)[0]} extension.",
                    strict,
                )
            )
        elif ext and _EXT.get(ext, fmt) != fmt:
            threats.append(
                ImageThreat(
                    "extension_mismatch",
                    f"The name says {ext} but the content is {fmt.upper()}.",
                    strictness == "high",
                )
            )
    if declared_mime_type and declared_mime_type.split(";")[0].strip().lower() not in (
        MIME[fmt],
        "image/jpg" if fmt == "jpeg" else "",
    ):
        threats.append(
            ImageThreat(
                "mime_mismatch",
                f"Declared as {declared_mime_type} but the content is {MIME[fmt]}.",
                strictness == "high",
            )
        )

    try:
        parsed = _PARSERS[fmt](data)
    except (_Malformed, struct.error, IndexError) as exc:
        detail = str(exc) if isinstance(exc, _Malformed) else "the file structure could not be read"
        return reject("malformed_image", f"Malformed {fmt.upper()}: {detail}.", fmt)

    result = ImageScanResult(
        True, fmt, MIME[fmt], "", parsed.width, parsed.height, threats, original_size=len(data)
    )
    result.metadata_found = list(dict.fromkeys(m.kind for m in parsed.meta))

    if not parsed.width or not parsed.height:
        threats.append(
            ImageThreat("malformed_image", "The image has no readable dimensions.", True)
        )
    elif parsed.width * parsed.height > max_pixels:
        threats.append(
            ImageThreat(
                "decompression_bomb",
                f"{parsed.width}x{parsed.height} is {parsed.width * parsed.height:,} pixels; the limit is {max_pixels:,}.",
                True,
            )
        )

    # Anything after the end of the image.
    trailing = data[parsed.end :]
    if trailing.strip(b"\x00"):
        hidden = _payload_threats(trailing, parsed.end, "after the end of the image")
        if hidden:
            for kind, detail, offset in hidden:
                threats.append(ImageThreat(kind, detail, True, offset))
        else:
            threats.append(
                ImageThreat(
                    "trailing_data",
                    f"{len(trailing):,} bytes of unknown data after the end of the image.",
                    strict,
                    parsed.end,
                )
            )

    # Scripts and archives inside metadata; oversized metadata.
    meta_total = 0
    for m in parsed.meta:
        meta_total += len(m.payload)
        for kind, detail, offset in _payload_threats(m.payload, m.offset, f"in {m.kind} metadata"):
            threats.append(ImageThreat(kind, detail, True, offset))
    if meta_total > max_meta:
        threats.append(
            ImageThreat(
                "oversized_metadata",
                f"{meta_total:,} bytes of metadata; the limit is {max_meta:,}.",
                strictness == "high",
            )
        )
    if strictness == "high":
        for kind, detail, offset in _payload_threats(
            data[: parsed.end], 0, "inside the image data", binary=False
        ):
            if not any(t.offset == offset for t in threats):
                threats.append(ImageThreat(kind, detail, True, offset))

    blocking = [t for t in threats if t.blocking]
    if blocking:
        result.safe = False
        result.reason = blocking[0].detail
        return result

    clean = parsed.stripped
    use_pillow = reencode is True or (reencode == "auto" and pillow_available())
    if reencode is True and not pillow_available():
        raise RuntimeError("Re-encoding needs Pillow: pip install 'argus-scan[image]'")
    if use_pillow:
        clean = (
            _reencode(clean, fmt, parsed, max_pixels)
            if not _needs_orientation(parsed)
            else _reencode(data[: parsed.end], fmt, parsed, max_pixels)
        )
        result.reencoded = True

    result.sanitized = clean
    result.metadata_removed = [k for k in result.metadata_found]
    if trailing:
        result.metadata_removed.append("TRAILING_DATA")
    warnings = [t for t in threats if not t.blocking]
    removed = ", ".join(result.metadata_removed) or "nothing to remove"
    result.reason = (
        f"Valid {fmt.upper()}; removed: {removed}"
        + (
            "; re-encoded."
            if result.reencoded
            else "; not re-encoded (install Pillow to re-encode)."
        )
        + (f" Warnings: {'; '.join(t.detail for t in warnings)}" if warnings else "")
    )
    return result


def _needs_orientation(parsed: _Parsed) -> bool:
    """EXIF orientation must be read from the original before the EXIF is dropped."""
    return any(m.kind == "EXIF" for m in parsed.meta)
