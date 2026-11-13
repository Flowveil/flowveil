# Architecture

Flowveil is a Rust workspace. The CLI imports observations, validates event
identities, optionally persists them in SQLite, and produces timelines or
candidate findings. Native live collectors and AI investigation remain planned.

## Personal-use scope

Flowveil targets individuals investigating their own computers. The primary
workflow is one on-demand audit, local event files, and an inspectable report.
It must work without account setup, external services, mandatory AI, or a
resident background process. Future live sessions should have an explicit
application scope, duration, cancellation path, and resource limits.

SQLite is an optional persistence path. It runs inside the CLI process and is
opened only for explicit database operations; normal JSONL audits do not need a
database. The SQLite library is currently bundled into the build, so optional
use does not mean a build without the SQLite dependency. Keep this implementation
simple; additional storage backends or service layers need a concrete personal
use case and evidence that the current approach is insufficient.

The common layer's next priorities are event-specific validation, unambiguous
identity, and bounded memory and disk use. These can be developed on Linux.
Native macOS permission and event-coverage checks remain a separate requirement.
Batch input is admitted under explicit encoded-byte, event-count, and per-record
budgets before deserialization or retention. SQLite writers cap database growth;
older evidence is never deleted automatically. These bounds limit input-driven
memory growth but are not an exact RSS quota. Native collection still requires
separate measurements and cancellation support.

```mermaid
flowchart TD
    A[JSONL events] --> C[flowveil-events: validation]
    B[Offline macOS eslogger capture] --> N[flowveil-collectors: normalization]
    N --> C
    C --> D[flowveil-storage: local SQLite]
    C --> E[flowveil-detection: deterministic rules]
    D --> E
    D --> T[CLI timeline]
    E --> F[CLI text / JSON findings and coverage]
    P[Explicit sensitive-path policy] --> E
```

## Crate boundaries

| Crate | Responsibility | Excluded responsibilities |
| --- | --- | --- |
| `flowveil-events` | Versioned observations, process context, source, outcome, validation | OS access, storage, risk decisions |
| `flowveil-collectors` | Pull-based event interface, JSONL and eslogger adapters, directory inventory, capability disclosure | Privilege escalation, blocking actions, risk scoring |
| `flowveil-storage` | Transactional SQLite import, replay detection, chronological queries | Evidence attestation, classification |
| `flowveil-detection` | Session-scoped correlation and explicit path policy | Collecting payloads, declaring verified exfiltration |
| `flowveil` | CLI orchestration, timelines, reports | Privileged OS monitoring |

The `Collector::next_event` contract replaces the original snapshot-only
interface. JSONL parsing and eslogger normalization consume records incrementally.
Audits and transactional imports materialize only inputs admitted by the configured
budget. Oversized records fail before unbounded parsing, and a budget violation
never returns a partial audit input. Timeline and finding JSON are serialized
from borrowed records, without building a second JSON copy of the full report.
This remains a batch tool rather than a continuous-monitoring agent.

## Observation and identity

Schema 1.1 includes typed process context and event provenance. Schema 1.0 is
readable for existing fixtures and stores, but reports disclose missing
provenance. See [event schema](events.md).

Each capture session identifies one source capture on one host and boot. The
eslogger adapter uses PID plus audit-token generation, scoped to that session,
so PID reuse and execution-image changes cannot silently join unrelated events.
`exec.target` identifies the new executable; `fork.child` identifies the child.
Parent relationships are recorded, not treated as proof of interprocess data flow.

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
Failed/attempted operations and truncated file paths do not trigger these rules.
Byte observations can describe existing connections, but neither rule proves
which content was transmitted. Cross-process causality is not inferred.

## Native collection boundary

macOS Endpoint Security and Network Extension will provide native events after
signing, entitlements, deployment, and permission validation. The current
eslogger importer is a developer tool for offline evidence, not a production
collector. Linux native adapters will use the same event contract. A future
agent must add bounded queues, cancellation, event-loss accounting, and local IPC.
