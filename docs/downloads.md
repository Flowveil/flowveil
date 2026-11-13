# Binary packages

The [Binary packages workflow](https://github.com/Flowveil/flowveil/actions/workflows/package.yml)
builds downloadable development archives. Open a successful run for the desired
commit and download its artifact. GitHub access to this private repository is
required. Artifacts expire after 14 days; maintainers can run the workflow again.
These are pre-release CI artifacts, not signed releases.

The artifact contains a `.tar.gz` archive and a matching `.sha256` file. Choose
`x86_64-unknown-linux-musl` for 64-bit x86 Linux. The macOS archive's target name
identifies the runner's native architecture: `aarch64` for Apple silicon or
`x86_64` for Intel. A package for another CPU is not interchangeable.

Verify the archive against the adjacent checksum, then extract it:

```bash
# Linux; use the actual downloaded filename in place of PACKAGE.
sha256sum -c PACKAGE.tar.gz.sha256
tar -xzf PACKAGE.tar.gz
cd PACKAGE
./flowveil doctor
./flowveil demo
./flowveil report --events samples/synthetic-events.jsonl --output example.html
```

On macOS, use `shasum -a 256 -c PACKAGE.tar.gz.sha256` for the checksum step.
Open `example.html` locally to try the viewer. The example is synthetic and
requires no collection permissions. Neither the executable nor the report needs
Rust, Python, Node, a database service, an account with Flowveil or a server.

The checksum detects changes relative to the supplied value; it is not a
signature or independent verification of the build. `BUILDINFO.json` records
the source commit, compiler, target and binary digest. Check that commit's
[CI result](https://github.com/Flowveil/flowveil/actions/workflows/ci.yml) as well
as its packaging result. Builds marked `source_dirty` are local experiments.
macOS archives are unsigned and not notarized; local execution policy may block
them. macOS native recording remains unimplemented.

## Record a Linux command

```bash
./flowveil doctor --probe
./flowveil record --output capture --duration 30 -- /path/to/command --its-option
./flowveil report --capture capture --sensitive-path /absolute/private/path --output report.html
```

Linux command recording requires kernel 5.6 or newer and permission to inspect
an owned child. It is a bounded diagnostic capture: the deadline or Ctrl+C
terminates the launched command tree. The binary does not change system policy.
See [Linux collection](linux-collection.md) for scope, omissions and cleanup.

No database is opened by these commands. SQLite is embedded and used only by
explicit history commands. Captures and reports remain local files.

## Build an archive locally

Maintainers need Python 3.9+, Rust and the platform C compiler. Linux static
builds also need the musl target and C compiler described in
[development](development.md#single-file-linux-build). From a clean checkout:

```bash
CC_x86_64_unknown_linux_musl=musl-gcc python3 tools/package-binary.py --toolchain 1.100.0 --target x86_64-unknown-linux-musl
# On a Mac, use its native target:
python3 tools/package-binary.py --toolchain 1.100.0 --target native
```

The tool builds from that checkout, checks the executable, and writes a new
archive and checksum under `dist/`. Existing outputs are never replaced.
`--allow-dirty` explicitly labels a local experiment; CI requires a clean
checkout. The archive contains the binary, documentation, synthetic samples,
build metadata and dependency notices. Packaging uses stable file ordering and
metadata for identical inputs; reproducible compilation is not established.
