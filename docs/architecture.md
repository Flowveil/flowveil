# Architecture

Flowveil is a Rust workspace. The CLI records scoped Linux commands or imports
observations, validates event identities, optionally persists events in SQLite,
and produces timelines or candidate findings. Native macOS collectors and AI
investigation remain planned.

## Personal-use scope

Flowveil targets individuals investigating their own computers. The primary
workflow is one on-demand audit, local event files, and an inspectable report.
It must work without account setup, external services, mandatory AI, or a
resident background process. Linux command sessions have an explicit command
scope, duration, cancellation path, and resource limits.

SQLite runs inside the CLI process. Normal JSONL audits need no database.
The macOS monitor uses a separate SQLite baseline in memory by default.
Only an explicit `--baseline` path persists those comparisons. The SQLite library is currently bundled into the build, so optional
use does not mean a build without the SQLite dependency. Keep this implementation
simple; additional storage backends or service layers need a concrete personal
use case and evidence that the current approach is insufficient.

The common layer enforces event-specific validation, process/session identity,
and explicit input, output and storage limits. These paths have Linux regressions.
Native macOS permission and event-coverage checks remain a separate requirement.
Batch input is admitted under explicit encoded-byte, event-count, and per-record
budgets before deserialization or retention. SQLite writers cap database growth;
older evidence is never deleted automatically. These bounds limit input-driven
memory growth but are not an exact RSS quota. Tracing overhead depends on the
command's syscall frequency; cancellation and cleanup have native regressions.

```mermaid
flowchart TD
    L[Owned Linux command] --> N
    A[JSONL events] --> C[flowveil-events: validation]
    B[Offline macOS eslogger capture] --> N[flowveil-collectors: normalization]
    N --> C
    C -->|Optional history| D[flowveil-storage: local SQLite]
    C --> E[flowveil-detection: deterministic rules]
    C --> T[CLI timeline]
    D --> E
    D --> T
    E --> F[Local HTML / text / JSON findings and coverage]
    P[Explicit sensitive-path policy] --> E
```

## Crate boundaries

| Crate | Responsibility | Excluded responsibilities |
| --- | --- | --- |
| `flowveil-events` | Versioned observations, process context, source, outcome, validation | OS access, storage, risk decisions |
| `flowveil-collectors` | Pull-based event interface, Linux command capture, JSONL and eslogger adapters, recording validation, inventory | Privilege escalation, blocking unrelated processes, risk scoring |
| `flowveil-storage` | Transactional SQLite import, replay detection, chronological queries, monitor baselines | Evidence attestation, classification |
| `flowveil-detection` | Session-scoped correlation and explicit path policy | Collecting payloads, declaring verified exfiltration |
| `flowveil` | CLI orchestration, private recording publication, timelines, reports | System-wide privileged monitoring |

The `Collector::next_event` contract replaces the original snapshot-only
interface. JSONL parsing and eslogger normalization consume records incrementally.
Audits and transactional imports materialize only inputs admitted by the configured
budget. Oversized records fail before unbounded parsing, and a budget violation
never returns a partial audit input. Timeline and finding JSON are serialized
from borrowed records, without building a second JSON copy of the full report.
Audits remain batch operations. The optional macOS background monitor uses
the same process snapshots and file exclusions as a single-PID watch. It
discovers matching executable paths on each scan, keeps a bounded history
of counts, and publishes a private local dashboard. A per-monitor Unix
socket handles status, pause, resume, and stop. The optional trust store adds
a loopback-only rule writer. Its exact exclusions run after the startup
allowlist and before comparison or retention. Priority grouping runs in the
viewer over retained observations. Sampling stays separate from
the event stream because an open descriptor cannot establish a read.

The monitor assigns descendants to the nearest selected executable and applies
file exclusions before comparison. Complete snapshots update resource digests
and daily aggregates in one transaction. The baseline has application ID
`0x46564231` and cannot be used as an event store. The review queue is bounded
and kept separately in the worker and its HTML output. A baseline error leaves
snapshot collection active and marks comparisons unavailable.

## Observation and identity

Schema 1.1 includes typed process context and event provenance. Schema 1.0 is
readable for existing fixtures and stores, but reports disclose missing
provenance. See [event schema](events.md).

Each capture session identifies one source capture on one host and boot. The
eslogger adapter uses PID plus audit-token generation, scoped to that session,
so PID reuse and execution-image changes cannot silently join unrelated events.
`exec.target` identifies the new executable; `fork.child` identifies the child.
Parent relationships are recorded, not treated as proof of interprocess data flow.

The Linux collector assigns a new session-scoped instance whenever it acquires
an observed process lifetime. All live tasks in that process share the instance
and stable pidfd; exec preserves it, including exec from a non-leader thread.
Kernel start ticks and PID remain checked metadata, not the sole identity key,
so retiring a lifetime cannot allow a later same-tick PID reuse to join it.

The current application ID in eslogger imports is the executable path, not a
verified bundle identity. Signing metadata is retained as reported, without an
independent trust assessment. Native bundle/helper attribution remains future work.

## Storage and evidence

Imports are atomic. An identical replay adds no rows. A different observation
with an existing ID rejects the whole batch. The payload stores the normalized
event; formatting and omitted eslogger fields are not archived. Keep source
captures separately when they are needed as evidence.

New database and normalized-output files use owner-only permissions on Unix.
Existing database permissions are not changed. Databases are not encrypted or
cryptographically authenticated. The application provides no update/delete
operation for events, but this is not protection against external file tampering.
Queries do not create missing stores. Prototype databases with the original
`events` table are readable, including schema 1.0 payloads. History files carry
SQLite application ID `0x46564c31` and a separate schema version. Unmarked legacy
files are accepted only with the known table/index shape and no unrelated
tables, views, or triggers. Unrecognized databases are rejected without changes.
Schema initialization and marker updates run in one transaction. The marker
identifies a file format; it is not an authenticity or tamper-resistance claim.
Legacy reads also compare each returned row's ID, timestamp, event type,
application and process identity against its payload before returning events.
Conflicting columns fail explicitly rather than returning an event from a
different application than the selected index entry.

Database schema 2 stores query projections alongside the original normalized
payload: integer timestamp seconds/nanoseconds, source identity/sequence, process
identity, and coverage counters. Indexed predicates select application, process,
session, and half-open time ranges before admitting payloads. Process identity
and sequence checks span imports. Loaded projections are checked against their
payloads. This detects inconsistency in returned records, not arbitrary external
tampering or omitted evidence. Timestamp projections preserve offset and nanosecond
semantics; sequence strings preserve the complete unsigned 64-bit range.

Timeline pages use an explicit limit and an event-ID cursor over the total display
order. Count, cursor lookup, and page retrieval share one read transaction.
Audits remain complete within their selected scope or fail the input budget.
Migration from the recognized original schema streams records within one write
transaction; read-only operations never migrate implicitly. SQLite uses a small
page cache and file-backed temporary sorting when necessary.

`EventBatch` and timeline pages carry capture summaries separately from selected
payloads. Filtering never reconstructs capture loss information solely from the
remaining events. JSONL summarizes before selection; SQLite scans source-indexed
metadata for represented captures within the same read snapshot. This retains
known sequence gaps across application, time, and page filters without loading
the full capture's event bodies or introducing a background service.

## Detection

Events are ordered by timestamp and source sequence within a collector/session.
Event IDs only break remaining display ties; they never establish which event
preceded another. Equal timestamps can correlate only when comparable source
sequence numbers establish the order. Rules keep the most recent eligible
sensitive-file observation per application, process instance, and session, plus
an earlier timestamp when a tied observation has ambiguous ordering. They
then match an outbound connection observation (`FV-PRIV-001`) or positive outbound
byte observation (`FV-PRIV-002`) within the configured window. Temporal order is
not proof of causality. Contradictory PIDs or known process start times within one
session/instance and duplicate collector/session sequence numbers reject an
input batch instead of producing findings from inconsistent identities. This
validates relationships between imported claims, not their authenticity.

Path classification is separate from stored observations. It matches absolute
path components without resolving paths on the analyst's machine. Imported
`sensitivity=high` remains supported and is labeled as an imported annotation.
Failed/attempted operations, truncated file paths and opens whose normalized mode
does not permit reading do not trigger these rules. Collectors interpret OS flag
encodings; the core consumes the optional boolean `read_capable`.
Reads with an explicitly zero `bytes_read` also stay out of correlation, so an
end-of-file check cannot replace earlier actual read evidence. Missing byte counts
remain unknown rather than being treated as zero.
Byte observations can describe existing connections, but neither rule proves
which content was transmitted. Cross-process causality is not inferred.

Candidate results also have a separate retained-data budget, enforced before
cloning evidence IDs or hashing a new finding. This prevents a long access ID
from multiplying memory across thousands of otherwise compact network events.
The CLI exposes `--max-finding-bytes`; library callers receive the same safe
default and can select an explicit limit.

## Native collection boundary

macOS Endpoint Security and Network Extension will provide native events after
signing, entitlements, deployment, and permission validation. The current
eslogger importer is a developer tool for offline evidence, not a production
collector. Linux x86_64 (GNU or musl) command capture uses a dedicated Rust worker thread
and `ptrace`. Only that thread's traced command tree is waited for; a one-event channel
bounds buffering. Stable pidfds identify individual owned processes for termination,
and `PTRACE_O_EXITKILL` protects against tracer-thread exit. A stalled consumer,
error or dropped collector cannot keep a command running indefinitely.

The collector reads only bounded path/address and process metadata. Descriptor
copies are queried with `stat`/socket metadata calls, never payload reads or writes.
File/descriptor races cause detected omissions rather than guessed attribution.
The CLI streams events into a private temporary directory and atomically publishes
`events.jsonl` plus `session.json` using no-replace rename. The manifest records
limits, exit/cutoff state, detected metadata omissions and a content digest.
Portable readers validate it before filtering, retaining context in the report.
Plain JSONL/SQLite event imports do not currently retain this separate manifest;
use `--capture` when its lifecycle and omission context matters. No daemon or
local IPC service is required. See [Linux collection](linux-collection.md).
