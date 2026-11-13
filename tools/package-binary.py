#!/usr/bin/env python3
# Licensed under the Apache License, Version 2.0.

"""Build a local binary archive with source metadata and dependency notices.

This is a maintainer tool. Python and Cargo are not needed to run the archive.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SUPPORTED_TARGETS = {
    "x86_64-unknown-linux-musl",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
}


def output(*command):
    return subprocess.check_output(command, cwd=ROOT, text=True).strip()


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()


def notice_files(package):
    root = Path(package["manifest_path"]).parent
    files = {
        path
        for path in root.iterdir()
        if path.is_file()
        and re.search(r"license|copying|copyright|notice", path.name, re.IGNORECASE)
    }
    if package.get("license_file"):
        files.add(root / package["license_file"])
    if not files:
        raise ValueError(f"No packaged license text found for {package['name']}")
    for path in sorted(files):
        if not path.resolve().is_relative_to(root.resolve()):
            raise ValueError(f"License path leaves package directory: {package['name']}")
        yield path.name, path.read_bytes()
    if package["name"] != "libsqlite3-sys":
        return
    # Preserve the bundled SQLite source's own copyright disclaimer as well as
    # the Rust binding's license. This package does not enable SQLCipher.
    source = (root / "sqlite3/sqlite3.c").read_text()
    notice = re.search(r"/\*\n\*\* 2001 September 15.*?\*/", source, re.DOTALL)
    if notice is None or "author disclaims copyright" not in notice.group():
        raise ValueError("Bundled SQLite copyright header needs review")
    yield "SQLITE-NOTICE.txt", (notice.group() + "\n").encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="native")
    parser.add_argument("--toolchain", default="1.100.0")
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    parser.add_argument("--allow-dirty", action="store_true", help="Label a local development build as dirty")
    args = parser.parse_args()
    rustc = ["rustc", f"+{args.toolchain}"]
    cargo = ["cargo", f"+{args.toolchain}"]
    compiler = output(*rustc, "-vV")
    host = next(line.removeprefix("host: ") for line in compiler.splitlines() if line.startswith("host: "))
    target = host if args.target == "native" else args.target
    if target not in SUPPORTED_TARGETS:
        raise ValueError(f"Unsupported binary package target: {target}")
    dirty = bool(output("git", "status", "--porcelain", "--untracked-files=normal"))
    if dirty and not args.allow_dirty:
        raise ValueError("Build from a clean checkout, or explicitly use --allow-dirty for a local experiment")
    commit = output("git", "rev-parse", "HEAD")
    epoch = int(output("git", "show", "-s", "--format=%ct", "HEAD"))
    metadata = json.loads(output(*cargo, "metadata", "--locked", "--format-version", "1", "--filter-platform", target))
    package = next(p for p in metadata["packages"] if p["name"] == "flowveil" and p["source"] is None)
    version = package["version"]
    if not re.fullmatch(r"[0-9A-Za-z.+-]+", version):
        raise ValueError("Unsupported version in package filename")
    label = f"flowveil-{version}-{commit[:12]}-{target}"
    if dirty:
        label += "-dirty"
    destination = args.output.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    archive_path = destination / f"{label}.tar.gz"
    checksum_path = destination / f"{label}.tar.gz.sha256"
    if os.path.lexists(archive_path) or os.path.lexists(checksum_path):
        raise FileExistsError(f"Package output already exists: {archive_path}")

    subprocess.run([*cargo, "build", "-p", "flowveil", "--release", "--locked", "--target", target], cwd=ROOT, check=True)
    binary = Path(metadata["target_directory"]) / target / "release/flowveil"
    if output(str(binary), "--version") != f"flowveil {version}":
        raise ValueError("Built binary version does not match package metadata")
    subprocess.run([str(binary), "doctor", "--format", "json"], stdout=subprocess.DEVNULL, check=True)
    subprocess.run([str(binary), "demo", "--format", "json"], stdout=subprocess.DEVNULL, check=True)
    if target.endswith("linux-musl"):
        headers = output("readelf", "-l", str(binary))
        dynamic = output("readelf", "-d", str(binary))
        if "INTERP" in headers or "(NEEDED)" in dynamic:
            raise ValueError("Linux archive requires a binary without dynamic library dependencies")

    files = {"flowveil": binary.read_bytes()}
    tracked = subprocess.check_output(
        ["git", "ls-files", "-z", "--", "README.md", "LICENSE", "NOTICE", "docs", "samples", "third-party"],
        cwd=ROOT,
    ).decode().split("\0")
    for name in filter(None, tracked):
        files[name] = (ROOT / name).read_bytes()
    dependencies = []
    for dependency in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
        if dependency["source"] is None:
            continue
        directory = f"licenses/{dependency['name']}-{dependency['version']}"
        names = []
        for name, data in notice_files(dependency):
            files[f"{directory}/{name}"] = data
            names.append(name)
        dependencies.append({"name": dependency["name"], "version": dependency["version"], "license": dependency["license"], "directory": directory, "files": names})
    files["licenses/dependencies.json"] = json_bytes(dependencies)
    rust_docs = Path(output(*rustc, "--print", "sysroot")) / "share/doc/rust"
    files["licenses/rust/COPYRIGHT-library.html"] = (rust_docs / "COPYRIGHT-library.html").read_bytes()
    for path in sorted((rust_docs / "licenses").glob("*.txt")):
        files[f"licenses/rust/{path.name}"] = path.read_bytes()
    if not (rust_docs / "licenses/Apache-2.0.txt").is_file():
        raise ValueError("Rust toolchain license texts are missing")
    for required in ["third-party/musl-COPYRIGHT", "third-party/llvm-LICENSE.txt"]:
        if required not in files:
            raise ValueError(f"Required runtime notice is not tracked: {required}")
    files["BUILDINFO.json"] = json_bytes({
        "package_format": 1,
        "version": version,
        "target": target,
        "source_commit": commit,
        "source_dirty": dirty,
        "rustc": compiler,
        "binary_bytes": len(files["flowveil"]),
        "binary_sha256": hashlib.sha256(files["flowveil"]).hexdigest(),
        "dependency_notices": "licenses/dependencies.json",
    })
    files["START-HERE.txt"] = ("""Flowveil — a local runtime investigation tool

From this directory:
  ./flowveil doctor
  ./flowveil demo
  ./flowveil report --events samples/synthetic-events.jsonl --output example.html

Open example.html in a browser. It works offline. The sample is synthetic.
See docs/downloads.md for the command-capture workflow and platform limits.
No database service, account, Rust, Python or Node installation is needed.

BUILDINFO.json identifies this build and the binary's SHA-256.
The adjacent .sha256 file checks archive integrity; it is not a signature.
This is a pre-release build. macOS native recording is not implemented.
Dependency notices include build dependencies conservatively; their presence
does not mean every listed package is linked into the executable.
""").encode()

    # Fixed timestamps, owners and file order make packaging stable for the
    # same binary and notices. This does not promise reproducible compilation.
    with tempfile.TemporaryDirectory(prefix=".flowveil-package-", dir=destination) as temporary:
        staged = Path(temporary) / "archive.tar.gz"
        with staged.open("xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=epoch) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                for name, data in sorted(files.items()):
                    info = tarfile.TarInfo(f"{label}/{name}")
                    info.size = len(data)
                    info.mode = 0o755 if name == "flowveil" else 0o644
                    info.mtime = epoch
                    archive.addfile(info, io.BytesIO(data))
        digest = hashlib.sha256(staged.read_bytes()).hexdigest()
        checksum = Path(temporary) / "checksum"
        checksum.write_text(f"{digest}  {archive_path.name}\n")
        os.link(staged, archive_path)
        try:
            os.link(checksum, checksum_path)
        except Exception:
            archive_path.unlink()
            raise
    print(json.dumps({"archive": str(archive_path), "checksum": str(checksum_path), "target": target, "source_commit": commit, "source_dirty": dirty, "archive_bytes": archive_path.stat().st_size}))


if __name__ == "__main__":
    main()
