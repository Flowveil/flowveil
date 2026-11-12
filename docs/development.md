# Build and development

## Prerequisites

- A stable Rust toolchain and Cargo for the long-term implementation.
- Python 3.10+ only if working with the compatibility prototype.
- macOS will be required for future native collector tests.

## Rust workspace

From the repository root:

```bash
cargo build --workspace
cargo test --workspace --all-targets
cargo run -p flowveil -- --help
cargo run -p flowveil -- demo --format json
```

The current Rust milestone requires no privileged access because it only reads
imported data. It does not yet implement the Python prototype's `scan` or
`ingest` commands.

## Python compatibility prototype

```bash
python3 -m pip install -e .
python3 -m unittest discover -s tests -v
python3 -m flowveil.cli demo
python3 -m flowveil.cli scan --format json
python3 -m flowveil.cli ingest --events samples/synthetic-events.jsonl --db events.sqlite
python3 -m flowveil.cli audit --db events.sqlite --format json
```

The Python code is not the target long-term runtime. Its tests and fixtures
serve as compatibility checks during the Rust migration.

## Repository map

```text
apps/flowveil-cli/     Rust CLI
crates/flowveil-*/    Rust core crates
src/flowveil/         Python compatibility prototype
samples/              Synthetic security events
tests/                Python regression tests
docs/                 Architecture and development documentation
.github/workflows/    CI configuration
```

## CI and releases

GitHub Actions is configured for Rust and Python tests on Ubuntu and macOS.
Check actual job results; configuration alone does not guarantee a passing
build. Flowveil is pre-release software. Event schema compatibility, artifact
signing, native collector permissions, and reproducible releases need further
work before a stable release.
