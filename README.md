# Flowveil

**Open-source runtime security auditing, with evidence you can inspect.**

*Unveil the Unseen.*

Flowveil is a CLI-first, local-first framework for investigating what applications
and processes do at runtime. It is designed to correlate security-relevant
activity—such as access to sensitive files followed by outbound network
connections—and produce reproducible findings backed by observed events.

The long-term goal is a cross-platform security auditing engine with native
collectors for macOS and Linux, deterministic detection rules, verifiable
evidence, and **optional** AI-assisted investigation. An AI model is not required
to collect events or run detection rules.

> **Development status:** Flowveil is early-stage software, not a complete
> endpoint security product. The Rust implementation currently analyzes
> **imported JSONL events**; it does not yet collect live process, file, or
> network activity. The Python compatibility prototype additionally provides
> basic application inventory and SQLite event storage.

## Why Flowveil?

**Flowveil** combines *flow*—the movement of data, execution, and information
through a system—with *veil*, a metaphor for activity hidden behind application
and operating-system boundaries. The name reflects our goal: **make runtime
behavior observable, understandable, and verifiable.**

Flowveil is not intended to be another general-purpose performance monitor or
antivirus product. It focuses on security investigation: understanding how
processes interact with sensitive resources, connecting related observations,
and separating suspicious patterns from validated security conclusions.

## What Flowveil does

- **Runtime behavior auditing:** inspect process, file, and network activity
  using a common event model, regardless of the platform supplying the data.
- **Behavior correlation:** identify related events sharing a process lifetime
  and bounded time window.
- **Evidence-backed findings:** cite observations, rule IDs, and limitations
  instead of treating suspicion as proof.
- **Automation-friendly investigation:** export structured JSON for scripts
  and security workflows.
- **Extensible collection:** add platform collectors behind a capability
  interface as native integrations become available.
- **Optional AI investigation (planned):** explain and explore findings without
  letting model output replace evidence.

### Current capabilities

| Capability | Status |
| --- | --- |
| Typed, versioned file and network events | Implemented in Rust |
| Deterministic file-to-network correlation | Implemented in Rust and Python |
| Candidate findings with evidence references | Implemented |
| JSONL auditing and CLI JSON output | Implemented in Rust and Python |
| SQLite ingestion and query | Python prototype only |
| Basic application directory inventory | Python prototype only |
| Live macOS/Linux security-event collection | Planned |
| Continuous background monitoring | Planned |
| Independent evidence verification | Planned |
| Optional AI investigation | Planned |

## Quick example

With a [Rust toolchain](https://www.rust-lang.org/tools/install):

```bash
cargo run -p flowveil -- demo
cargo run -p flowveil -- audit --events samples/synthetic-events.jsonl
cargo run -p flowveil -- audit --events samples/synthetic-events.jsonl --format json
```

The bundled events are **synthetic**. The sample contains sensitive file access
followed by an outbound network connection from the same process instance.
Flowveil reports a **candidate finding**, not proof that the file was uploaded.

Example report (abridged):

```json
{
  "schema_version": "1.0",
  "events_examined": 3,
  "findings": [{
    "rule_id": "FV-PRIV-001",
    "severity": "medium",
    "confidence": "low",
    "status": "candidate",
    "evidence_event_ids": ["evt-01", "evt-02"],
    "limitation": "Temporal correlation only. No file content or data exfiltration has been verified."
  }]
}
```

## How it works

1. **Collect or import** normalized events from trusted sources.
2. **Validate** structure and process-instance identity.
3. **Correlate** events with deterministic, bounded rules.
4. **Report** findings with evidence references and explicit limits.
5. **Investigate** further using authorized platform tools and optional AI.

Collectors must disclose what they can observe. **No finding** must never be
interpreted as **no risk** when coverage is incomplete.

## Architecture at a glance

```mermaid
flowchart TD
    A["Platform collectors / JSONL imports"] --> B["Normalized security events"]
    B --> C["Deterministic correlation and detection"]
    C --> D["Findings with evidence references"]
    D --> E["CLI / JSON reports"]
    D -.-> F["Optional AI investigation (planned)"]
```

The architecture keeps operating-system collectors separate from the Rust
auditing core. Collectors report **what was observed**; rules identify candidate
patterns; evidence validation determines what can actually be concluded. AI
is an optional investigation layer, never a prerequisite for collection or
deterministic detection. The current Rust implementation supports JSONL input
and candidate detection; native collectors and independent evidence validation
remain planned. See the [architecture guide](docs/architecture.md) and
[ADR-0001](docs/adr/0001-rust-runtime-auditing-architecture.md) for details.

## Documentation

| Guide | Contents |
| --- | --- |
| [Architecture](docs/architecture.md) | Components, boundaries, and data flow |
| [Build and development](docs/development.md) | Prerequisites, builds, tests, repository layout |
| [CLI reference](docs/cli.md) | Rust CLI and Python compatibility commands |
| [Security and evidence model](docs/security-model.md) | Trust assumptions, findings, and privacy guarantees |
| [ADR-0001](docs/adr/0001-rust-runtime-auditing-architecture.md) | Accepted architecture decisions |
| [Contributing](CONTRIBUTING.md) | Contribution guidelines |
| [Security policy](SECURITY.md) | Vulnerability reporting |

## Principles

**CLI-first · Local-first · Cross-platform core · Evidence-first · AI optional**

Current audit logic runs locally and makes no outbound requests. Imported
security logs can contain sensitive metadata and should be protected.

## Roadmap

The Rust core is under active development. Next are local event storage,
independent evidence validation, authorized macOS collection, Linux support,
and optional AI investigation. Platform-specific monitoring will require
appropriate permissions and validation before it is described as available.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
See [NOTICE](NOTICE) for project attribution.
