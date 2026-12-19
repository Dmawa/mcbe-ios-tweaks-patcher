#!/usr/bin/env python3
"""Build small ARM64 Mach-O / IPA fixtures from the 1.21.80 binary functions.

Usage:
    python3 tests/make_fixtures.py review-45a51691/minecraftpe tests/fixtures
"""
from pathlib import Path
import hashlib
import plistlib
import struct
import sys
import zipfile

CAM_VA = 0x100011948
CAM_SIZE = 0x380
ITEM_VA = 0x101309510
ITEM_SIZE = 0xA10
NOP = b"\x1f\x20\x03\xd5"
ADD_X1_X0_X8 = b"\x01\x00\x08\x8b"
MOV_X1_XZR = bytes.fromhex("e1031faa")
STORE = bytes.fromhex("e01b00fd")  # str d0, [sp, #0x30]

# Relative to the function start in this build.
CAM_NOP_OFFSETS = [0x19C, 0x1A0, 0x1A4, 0x1AC, 0x2B0, 0x2B4]
ITEM_ADD_OFFSETS = [0x308, 0x664, 0x7E4]


def uleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def macho(text: bytes) -> bytes:
    text_off = 0x1000
    text_va = 0x100001000
    image_base = 0x100000000
    fs_off = 0x2000
    fs_blob = uleb(text_va - image_base) + uleb(CAM_SIZE)
    total = fs_off + len(fs_blob)

    seg = struct.pack(
        "<II16sQQQQIIII",
        0x19, 72 + 80, b"__TEXT".ljust(16, b"\0"),
        image_base, 0x4000, 0, total, 5, 5, 1, 0,
    )
    sect = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text".ljust(16, b"\0"), b"__TEXT".ljust(16, b"\0"),
        text_va, len(text), text_off, 4, 0, 0, 0x80000400, 0, 0, 0,
    )
    build = struct.pack("<IIIIII", 0x32, 24, 2, 0x000F0000, 0x00110000, 0)
    fstarts = struct.pack("<IIII", 0x26, 16, fs_off, len(fs_blob))
    cmds = seg + sect + build + fstarts
    hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 3, len(cmds), 0, 0)
    raw = bytearray(total)
    raw[:32] = hdr
    raw[32:32 + len(cmds)] = cmds
    raw[text_off:text_off + len(text)] = text
    raw[fs_off:fs_off + len(fs_blob)] = fs_blob
    return bytes(raw)


def make_ipa(macho_bytes: bytes, version: str, build: str) -> bytes:
    info = plistlib.dumps({
        "CFBundleIdentifier": "com.mojang.minecraftpe",
        "CFBundleExecutable": "minecraftpe",
        "CFBundleShortVersionString": version,
        "CFBundleVersion": build,
    }, fmt=plistlib.FMT_BINARY)
    import io
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        zi = zipfile.ZipInfo("Payload/Minecraft.app/Info.plist")
        zi.create_system = 3
        zi.external_attr = 0o100644 << 16
        z.writestr(zi, info)
        zi = zipfile.ZipInfo("Payload/Minecraft.app/minecraftpe")
        zi.create_system = 3
        zi.external_attr = 0o100755 << 16
        z.writestr(zi, macho_bytes)
    return out.getvalue()


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    src = Path(sys.argv[1]).read_bytes()
    out = Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    cam = bytearray(src[CAM_VA - 0x100000000:CAM_VA - 0x100000000 + CAM_SIZE])
    item = bytearray(src[ITEM_VA - 0x100000000:ITEM_VA - 0x100000000 + ITEM_SIZE])

    applied = macho(bytes(cam) + bytes(item))
    (out / "applied.macho").write_bytes(applied)
    (out / "applied.ipa").write_bytes(make_ipa(applied, "1.21.80", "1.21.80.03"))

    ready_cam = bytearray(cam)
    for off in CAM_NOP_OFFSETS:
        assert ready_cam[off:off + 4] == NOP, hex(off)
        ready_cam[off:off + 4] = STORE
    ready_item = bytearray(item)
    for off in ITEM_ADD_OFFSETS:
        assert ready_item[off:off + 4] == MOV_X1_XZR, hex(off)
        ready_item[off:off + 4] = ADD_X1_X0_X8
    ready = macho(bytes(ready_cam) + bytes(ready_item))
    (out / "ready.macho").write_bytes(ready)
    (out / "ready.ipa").write_bytes(make_ipa(ready, "1.21.80", "1.21.80.03"))
    (out / "empty_profiles.json").write_text('{"profiles":[]}\n', encoding="utf-8")
    for p in sorted(out.iterdir()):
        print(p.name, len(p.read_bytes()), hashlib.sha256(p.read_bytes()).hexdigest())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
