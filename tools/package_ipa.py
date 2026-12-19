#!/usr/bin/env python3
"""Package one .app directory as a minimal unsigned IPA.

Usage:
    python3 tools/package_ipa.py build/MCBETweaksPatcher.app dist/MCBETweaksPatcher_unsigned.ipa
"""
import os
import stat
import sys
import zipfile


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    app = os.path.abspath(sys.argv[1])
    out = os.path.abspath(sys.argv[2])
    if not os.path.isdir(app) or not app.endswith(".app"):
        print("expected a .app directory", file=sys.stderr)
        return 1
    os.makedirs(os.path.dirname(out), exist_ok=True)
    if os.path.exists(out):
        os.remove(out)
    app_name = os.path.basename(app)
    count = 0
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for root, dirs, files in os.walk(app):
            dirs.sort()
            for name in sorted(files):
                full = os.path.join(root, name)
                rel = os.path.join("Payload", app_name, os.path.relpath(full, app)).replace(os.sep, "/")
                st = os.stat(full)
                mode = stat.S_IMODE(st.st_mode)
                if rel == f"Payload/{app_name}/{os.path.basename(app)[:-4]}":
                    mode = 0o755
                info = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = (mode | stat.S_IFREG) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                info.compress_level = 9
                with open(full, "rb") as fh:
                    zf.writestr(info, fh.read())
                count += 1
    print(f"OK {out} ({count} files, {os.path.getsize(out)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
