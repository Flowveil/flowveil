#!/usr/bin/env python3
# Licensed under the Apache License, Version 2.0.
"""Build the native macOS menu and optionally install it for the current user."""

import argparse
import json
import os
from pathlib import Path
import platform
import plistlib
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "apps/flowveil-menu"
APP = Path.home() / "Applications/Flowveil.app"
CONFIG = Path.home() / "Library/Application Support/Flowveil/monitor.json"


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def build_icon(iconset, destination):
    iconset.mkdir()
    source = ROOT / "docs/assets/flowveil-icon.svg"
    for points in (16, 32, 128, 256, 512):
        for scale in (1, 2):
            pixels = str(points * scale)
            suffix = "@2x" if scale == 2 else ""
            output = iconset / f"icon_{points}x{points}{suffix}.png"
            run("sips", "-s", "format", "png", "-z", pixels, pixels, source, "--out", output)
    run("iconutil", "-c", "icns", iconset, "-o", destination)


def build(destination):
    if os.path.lexists(destination):
        raise SystemExit(f"Destination already exists: {destination}")
    run("cargo", "build", "--release", "--locked", "-p", "flowveil")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        bundle = Path(tmp) / "Flowveil.app"
        binaries = bundle / "Contents/MacOS"
        binaries.mkdir(parents=True)
        resources = bundle / "Contents/Resources"
        resources.mkdir()
        icon = resources / "Flowveil.icns"
        build_icon(Path(tmp) / "Flowveil.iconset", icon)
        launcher = resources / "Flowveil Connect Codex.command"
        shutil.copyfile(SOURCE / launcher.name, launcher)
        launcher.chmod(0o755)
        for name in ["LICENSE", "NOTICE"]:
            shutil.copyfile(ROOT / name, resources / name)
        shutil.copytree(ROOT / "third-party", resources / "third-party")
        with (bundle / "Contents/Info.plist").open("wb") as stream:
            plistlib.dump({
                "CFBundleIdentifier": "io.flowveil.menu",
                "CFBundleName": "Flowveil",
                "CFBundleDisplayName": "Flowveil",
                "CFBundlePackageType": "APPL",
                "CFBundleExecutable": "Flowveil",
                "CFBundleIconFile": icon.name,
                "CFBundleShortVersionString": "0.1.0",
                "CFBundleVersion": "10",
                "LSMinimumSystemVersion": "13.0",
                "LSUIElement": True,
                "LSMultipleInstancesProhibited": True,
                "NSHighResolutionCapable": True,
            }, stream)
        cli = binaries / "flowveil-cli"
        shutil.copy(ROOT / "target/release/flowveil", cli)
        run("xcrun", "swiftc", "-swift-version", "6", "-O", "-target",
            platform.machine() + "-apple-macos13.0", SOURCE / "Monitor.swift",
            SOURCE / "CodexConnection.swift", SOURCE / "AppDelegate.swift", SOURCE / "main.swift", "-o", binaries / "Flowveil")
        run("codesign", "--force", "--sign", "-", "--identifier", "io.flowveil.cli", cli)
        run("codesign", "--force", "--sign", "-", bundle)
        run("codesign", "--verify", "--strict", "--deep", bundle)
        bundle.rename(destination)
    print(f"Built {destination}")


def absolute(value):
    # Preserve release symlinks so the CLI resolves the current version on login.
    return os.path.abspath(os.path.expanduser(value))


def configure(args):
    if os.path.lexists(CONFIG):
        raise SystemExit(f"Existing configuration left intact: {CONFIG}")
    output = Path(args.output)
    if not output.parent.is_dir() or os.path.lexists(output):
        raise SystemExit("Choose an unused --output in an existing directory.")
    for path in args.executable:
        if not Path(path).is_file() or not os.access(path, os.X_OK):
            raise SystemExit(f"Unavailable executable: {path}")
    if args.audit_workspace and not args.workspace:
        raise SystemExit("--audit-workspace requires --workspace")
    if any(not Path(w).is_dir() for w in args.workspace):
        raise SystemExit("Every workspace must be an existing directory.")
    if args.allowlist and not Path(args.allowlist).is_file():
        raise SystemExit("The allowlist must be an existing file.")
    options = []
    for name in ("workspace", "sensitive_path"):
        for path in getattr(args, name):
            options.extend(["--" + name.replace("_", "-"), path])
    for name in ("baseline", "daily_store", "trust_store", "allowlist"):
        path = getattr(args, name)
        if path:
            options.extend(["--" + name.replace("_", "-"), path])
    for name in ("audit_workspace", "notify", "follow_releases"):
        if getattr(args, name):
            options.append("--" + name.replace("_", "-"))
    build(APP)
    CONFIG.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with os.fdopen(os.open(CONFIG, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
        json.dump(dict(output=args.output, executables=list(dict.fromkeys(args.executable)),
                       options=options), stream, indent=2, ensure_ascii=False)
    run("open", APP, *(["--args", "--enable-login"] if args.login else []))
    print(f"Configuration saved in {CONFIG}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    check = sub.add_parser("build", help="Build only, without installing or launching")
    check.add_argument("destination", type=Path)
    install = sub.add_parser("install", help="Install and open the menu app")
    install.add_argument("--login", action="store_true", help="Register as a macOS login item")
    install.add_argument("--output", required=True, type=absolute)
    install.add_argument("--executable", action="append", required=True, type=absolute)
    for flag in ("workspace", "sensitive-path"):
        install.add_argument("--" + flag, action="append", default=[], type=absolute)
    for flag in ("baseline", "daily-store", "trust-store", "allowlist"):
        install.add_argument("--" + flag, type=absolute)
    for flag in ("audit-workspace", "notify", "follow-releases"):
        install.add_argument("--" + flag, action="store_true")
    args = parser.parse_args()
    if platform.system() != "Darwin":
        parser.error("The menu requires macOS.")
    if args.mode == "build":
        build(args.destination.absolute())
    else:
        configure(args)


if __name__ == "__main__":
    main()
