# Event schema and identity

The Rust event model accepts version `1.0` for existing data and produces version
`1.1` for normalized observations. JSONL contains one event per nonempty line.
Unknown top-level fields and duplicate event IDs are rejected. Timestamps must
be RFC3339 with an explicit timezone. Readers enforce byte and record budgets
before retaining input; oversized inputs fail without a successful partial report.

## Common fields

| Field | Meaning |
| --- | --- |
| `schema_version` | `1.0` or `1.1` |
| `event_id` | Stable observation identity; replays retain the same ID |
| `timestamp` | Observed event time, normalized to UTC on deserialization |
| `event_type` | `file.access`, `network.connect`, `network.transfer`, `process.exec`, `process.fork`, `process.exit` |
| `application_id` | Source-provided application identity; eslogger imports use the executable path |
| `process_instance_id` | Lifetime/execution identity, not just a PID |
| `resource` | Observed path, endpoint, or executable |
| `source` | Required in 1.1: collector, session ID, optional sequence, synthetic marker |
| `process` | Required in 1.1: PID, executable, optional parent instance ID, UID, and start time |
| `outcome` | `unknown` (default), `attempt`, `success`, or `failure` |
| `attributes` | Event-specific observations and legacy annotations |

Optional fields inside `source` and `process` can be null. Older records without
these contexts remain readable, and reports count missing provenance. A default
unknown outcome must never be interpreted as confirmed success.

`success` describes the observed operation, not the success of the entire
application. In particular, a process exit event may have a nonzero wait status.
Open notifications stay `unknown` because the adapter does not infer a completed
read or syscall result from authorization metadata.

## Capture and process identity

A session denotes one capture on one host and boot. Producers must choose unique
session identifiers; reusing one for unrelated data can cause false associations.
The eslogger adapter constructs IDs as follows:

```text
event_id            = eslogger:<session>:<global_seq_num>
process_instance_id = <session>:<audit_token.pid>:<audit_token.pidversion>
```

The generation distinguishes PID reuse and execution changes. `exec` uses the
new target's identity. `fork` uses the child's identity and points to the parent's
instance. Parent relationships are context, not proof that bytes or file contents
passed between processes.

The normalizer requires eslogger schema 1, NOTIFY action type, global sequence,
valid timestamp, and process PID/generation/executable. This is an experimental
adapter for a version-dependent Apple output format, not a stable cross-version
collector guarantee. Signing IDs and team IDs are retained as observations and
do not establish a trusted application identity.

## Attributes consumed by detection

| Event | Attributes |
| --- | --- |
| `file.access` | `operation=read` or `open`; optional legacy `sensitivity=high`; `path_truncated=true` excludes matching; `read_capable=false` excludes opens; `bytes_read=0` excludes reads |
| `network.connect` | `direction=outbound` |
| `network.transfer` | `direction=outbound`, positive integer `bytes_sent` |

Network connect records must describe their actual phase through `outcome`;
failed or attempted operations do not trigger current rules. A source that only
observed an attempted connection must not label it as successful. Transfers
should describe a byte delta for the event interval, not a repeatedly reported
cumulative counter. Linux command capture emits syscall-return byte deltas for
supported IPv4/IPv6 socket operations, including existing connections.

Open events may include `read_capable`, a boolean normalized from the source's
open mode. Linux sets it false for write-only, path-only and non-read modes;
eslogger imports check Darwin's `FREAD` bit and exclude event-only opens.
The raw `open_flags` value remains unchanged. Linux syscall flags and Apple's
[Endpoint Security `fflag`](https://developer.apple.com/documentation/endpointsecurity/es_event_open_t/fflag)
use different encodings; the core rules never interpret raw platform bits.
Darwin mode values come from Apple's [fcntl definitions](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/fcntl.h).
Missing mode metadata stays unknown, preserving older imports. A true value
describes the observed open mode, not a completed read. Opens explicitly marked
false remain visible in timelines but do not start a sensitive-read correlation
or replace earlier eligible access evidence.

A read explicitly returning zero bytes does not trigger a candidate or replace
an earlier eligible access. This keeps an end-of-file check from becoming the
cited evidence when actual data was read just before it. Older read observations
without byte counts remain eligible but do not establish a measured transfer.
All zero-byte events stay in the timeline.

The eslogger adapter also retains selected open flags, device/inode, path
truncation, signing metadata, and wait status when available. It drops command
arguments, environment variables, and unselected fields rather than archiving
all raw JSON. It does not read file contents or assign sensitivity labels.

## Coverage and annotations

`source_sequence_gap` records missing sequence positions between adjacent input
records. A gap can reflect loss or filtering; its cause is unknown. It does not
cover events before the first record, after the last, or outside subscriptions.
Reports therefore expose `total_dropped_events: null` even when no gaps were seen.

Reports keep `capture_context` separate from selected event payloads. For each
session represented in an audit or timeline page, it summarizes every available
observation in that session, including other applications and times outside the
selected range. Filtering an application or displaying one page therefore does
not erase gaps recorded on another process in the same capture. Unrelated
captures are excluded. Counts describe the available source/history, not the
number of events selected for detection. An empty result has no represented
captures; zero gaps still cannot establish complete collection.

SQLite reads this context from indexed metadata in the same snapshot as the
selected events. JSONL computes it before filtering the admitted file. Imported
gap claims remain unverified, and multiple source collectors can contribute to a
session. Sums saturate at `u64::MAX` with `gap_count_saturated: true` if necessary.

Sensitive-path policy is supplied at audit time and recorded in the report.
It never rewrites source events. Legacy imported sensitivity annotations are
labeled `imported_event_attribute`; explicit path matches are `configured_path`.

Storage preserves normalized observations, not original JSON byte formatting.
It rejects conflicting IDs but does not provide signatures, hashes of original
captures, or independent evidence validation.

## Event-specific validation

Schema 1.1 file events require an operation: `open`, `read`, `write`, `close`,
`create`, `rename`, `unlink`, or `metadata`. Network events require `inbound` or
`outbound` direction. Transfers require an unsigned integer byte delta for their
direction (`bytes_sent` outbound, `bytes_received` inbound); zero is valid but does
not trigger a transfer finding. Missing, negative, fractional, or string-valued
byte counters are errors rather than silently ignored observations.

If present, byte counts, sequence gaps, open flags, device IDs, and inode IDs must
be unsigned integers; `path_truncated` and `read_capable` must be booleans. Parent instance IDs
must be nonempty and different from the process instance itself. The eslogger
adapter caps capture session IDs at 128 ASCII bytes. Schema 1.0 keeps its older
required-field contract, but known optional numeric/boolean fields are checked.
