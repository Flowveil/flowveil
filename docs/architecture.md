# Architecture

Flowveil is a modular, CLI-first runtime security auditing framework. Its
platform-independent Rust core processes normalized security events; platform
collectors and optional AI tooling remain outside deterministic detection.

## Intended data flow

```mermaid
flowchart TD
    A["Native collectors or JSONL import"] --> B["Event validation"]
    B --> C["Local event store"]
    C --> D["Correlation and detection"]
    D --> E["Evidence-backed findings"]
    E --> F["CLI and JSON reports"]
    E --> G["Optional AI investigation"]
```

This is the target architecture, not the currently implemented pipeline. The
Rust CLI imports JSONL into memory and runs the first deterministic rule.
Rust storage, live collectors, independent evidence validation, and AI
investigation are not implemented yet.

## Rust workspace

| Component | Responsibility | Current state |
| --- | --- | --- |
| `crates/flowveil-events` | Typed events, schema validation, event identities | Initial implementation |
| `crates/flowveil-collectors` | Collector interface and capability declarations | Interface only |
| `crates/flowveil-detection` | Deterministic candidate detection | Initial rule implemented |
| `apps/flowveil-cli` | Import, audit, text and JSON output | Initial commands implemented |

The Python prototype remains in `src/flowveil/` as a behavior compatibility
reference. It has SQLite storage and basic application directory inventory,
which have not yet been ported to the Rust CLI.

## Module boundaries

- **Events:** no OS API, database, UI, or AI dependency.
- **Collectors:** report observations and coverage; never assess risk.
- **Detection:** evaluates normalized events and emits candidate findings.
- **Evidence:** will validate references, provenance, and missing evidence.
- **AI:** will be an optional, read-only investigator using bounded tools.

Platform adapters must map native process and resource identities into the
common model and disclose unsupported capabilities. PID alone is not a safe
process-instance identifier. On macOS, future Network Extension and Endpoint
Security integration will require code signing, entitlements, and user consent.

## Deployment evolution

1. On-demand CLI audits of imported data or authorized snapshots.
2. Optional local agent with bounded collection queues and local IPC.
3. Optional integrations and AI investigation.

The default deployment does not require a server, message queue, or external
model provider. See [ADR-0001](adr/0001-rust-runtime-auditing-architecture.md).
