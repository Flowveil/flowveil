# CLI reference

Two CLI implementations currently coexist. Rust is the long-term direction;
Python is a temporary compatibility prototype.

## Rust CLI

Run commands with `cargo run -p flowveil --` from the repository root.

| Command | Purpose |
| --- | --- |
| `demo` | Audit bundled synthetic events |
| `audit --events PATH` | Audit local JSONL events |
| `audit --events PATH --app APP_ID` | Filter by application identifier |
| `audit --events PATH --window SECONDS` | Correlation window from 1 to 3600 seconds |
| `audit --events PATH --format json` | Produce structured JSON |
| `--help` / `--version` | Display CLI information |

```bash
cargo run -p flowveil -- demo
cargo run -p flowveil -- audit --events samples/synthetic-events.jsonl --app com.example.editor
cargo run -p flowveil -- audit --events samples/synthetic-events.jsonl --window 10 --format json
```

The Rust CLI currently imports JSONL files and cannot monitor live activity.
See [sample events](../samples/synthetic-events.jsonl) for the current schema.

## Python compatibility CLI

Install with `python3 -m pip install -e .`.

| Command | Purpose |
| --- | --- |
| `scan` | Inventory application entries in common directories |
| `ingest --events PATH --db PATH` | Import JSONL into local SQLite |
| `audit --events PATH` | Audit JSONL events |
| `audit --db PATH` | Audit imported SQLite events |
| `demo` | Run the bundled synthetic example |

The `scan` command is not a malware scan, a permission audit, or a network
monitor. It cannot establish that an application is safe or malicious.

## Findings and exit codes

The Rust CLI exits with `0` when a command succeeds and `2` on invalid input
or execution failure. Finding a candidate does not imply a nonzero exit code.
Candidate findings reference events and explicitly state the limits of proof.
