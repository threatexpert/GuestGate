"""Check the ZIPs that this runner will upload, using the app's release version."""

import os
import plistlib
import re
import sys
import zipfile
from pathlib import Path


def main(platform):
    with Path("native/macos/Info.plist").open("rb") as plist:
        tag = "v" + plistlib.load(plist)["CFBundleShortVersionString"]
    ui = Path("frontend/index.html").read_text(encoding="utf-8")
    if not re.search(r'id="app-version"[^>]*>\s*' + re.escape(tag) + r'\s*<', ui):
        sys.exit(f"The UI version must match {tag}")
    if os.getenv("GITHUB_REF_TYPE") == "tag" and os.getenv("GITHUB_REF_NAME") != tag:
        sys.exit(f"The Git tag must match the application version {tag}")

    expected = {f"GuestGate-{tag}-{platform}-{arch}.zip" for arch in ("amd64", "arm64")}
    actual = {p.name for p in Path("dist").glob("*.zip")}
    if actual != expected:
        sys.exit(f"Expected {sorted(expected)}, found {sorted(actual)}")
    required = {"README.md", "README_EN.md", "LICENSE", "wechat-qr.svg"}
    if platform == "windows":
        required.update(("GuestGate.exe", "GuestGateRecorder.dll"))
    else:
        required.update(("GuestGate.app/Contents/MacOS/GuestGate", "GuestGate.app/Contents/Info.plist"))
    for name in sorted(expected):
        with zipfile.ZipFile(Path("dist") / name) as archive:
            missing = required.difference(archive.namelist())
            if missing or archive.testzip() is not None:
                sys.exit(f"Invalid package {name}, missing entries: {sorted(missing)}")
        print(f"Verified {name}")


if __name__ == "__main__":
    main(sys.argv[1])
