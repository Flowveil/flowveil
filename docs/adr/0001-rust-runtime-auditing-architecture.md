# ADR-0001: Rust-based runtime security auditing architecture

- Status: Accepted
- Date: 2026-11-12
- License: Apache-2.0

## Context

Flowveil needs to audit runtime security behavior across platforms while
keeping evidence reproducible, limiting event collection overhead, and avoiding
dependency on any single AI provider. The initial Python prototype validates
an event schema and a candidate correlation rule, but is not a live collector.

## Decision

1. Build the long-term core as a Rust workspace with explicit crate boundaries.
2. Use a CLI-first, local-first, evidence-first approach.
3. Prioritize on-demand auditing; continuous monitoring is a later capability.
4. Keep platform collectors behind capabilities and event interfaces.
5. Use deterministic rules for candidate detection and evidence references.
6. Treat AI as an optional, read-only investigator through a controlled API.
7. Start on macOS and add Linux collectors after core semantics stabilize.
8. Use Rust for the complete runtime and CLI. The Python prototype was removed on
   2026-11-13 after its inventory, SQLite storage, and regression coverage were ported.
9. Target personal computers and individual users. Default to on-demand,
   application-scoped investigation with local metadata and an inspectable report.
10. Keep SQLite as optional local persistence; JSONL auditing does not require a
    database. Do not require external services, accounts, or a resident daemon.
11. Prioritize bounded resource use and event correctness. Add infrastructure or
    abstractions only when a demonstrated personal-use scenario requires them.

## Boundaries

| Crate | Responsibility | Not responsible for |
| --- | --- | --- |
| `flowveil-events` | Typed events and validation | OS access, databases, AI |
| `flowveil-collectors` | Collector interface and capability declarations | Risk assessment |
| `flowveil-detection` | Deterministic rules and candidate findings | Confirming exfiltration |
| `flowveil-storage` | Transactional local SQLite evidence storage | Evidence attestation |
| `flowveil` | CLI, timelines, and report serialization | Privileged OS monitoring |

Future crates may provide independent evidence verification and AI investigation
once real collector requirements justify these boundaries. The collector contract
now consumes events incrementally; offline eslogger import is a development aid,
not a native runtime collector.

## Security invariants

- Unobserved behavior must never be treated as confirmed absence of risk.
- A PID alone is not a trustworthy process-instance identifier.
- Raw collected events are immutable and may contain sensitive information.
- Candidate findings must reference observed event IDs and state limitations.
- Temporal correlation does not prove that specific data was uploaded.
- AI must not modify evidence or independently promote a candidate to validated.
- Platform capabilities and collection gaps must be exposed to users.

## Consequences

Rust provides a more suitable foundation for long-running agents but introduces
initial development and FFI complexity. macOS system extensions require proper
signing, entitlements, and user consent, and cannot be validated by Linux-only
CI. The first Rust milestone processes imported events rather than live traffic.

Implementation update (2026-11-13): a bounded Linux x86_64 command collector now
supports the local investigation workflow and has real file/socket, process
lifecycle and cleanup regressions on the available Linux host. This advances
the Linux work ahead of native macOS integration without claiming macOS
collection readiness. Portable macOS analysis continues to use offline imports;
Endpoint Security and Network Extension still require real-host acceptance.

## Follow-up decisions

- ADR for the versioned cross-platform event schema and provenance fields.
- ADR for local store retention, encryption, and audit evidence integrity.
- ADR for bounded collection queues, dropped-event accounting, and IPC.
- ADR for opt-in AI data minimization and permissioned investigation tools.
