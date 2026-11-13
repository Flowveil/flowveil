# Security and evidence model

Flowveil supports runtime security investigation, not unsupported claims of
data exfiltration or compromise.

## Observations and conclusions

1. **Observed event:** a collector reports an action by a process or resource.
2. **Correlated behavior:** multiple observations satisfy a reproducible rule.
3. **Validated violation:** separate evidence supports a specific conclusion
   under explicit verification criteria.

The connection rule, `FV-PRIV-001`, reports correlated candidate behavior: a
high-sensitivity file access followed by an outbound connection from the same
process instance within a time window. This does **not** prove that the file
contents were transmitted.

## Finding dimensions

- **Severity:** potential impact if the behavior is real.
- **Confidence:** completeness and strength of supporting evidence.
- **Status:** candidate, under investigation, validated, rejected, or
  inconclusive (future workflow).
- **Limitations:** blind spots, missing context, encrypted payloads, and
  ambiguous process attribution.

A high-severity hypothesis may have low confidence. AI text must never
automatically promote a candidate finding to a validated finding.

## Trust boundaries

- Collectors report observations and their capability gaps.
- Normalized events retain trustworthy provenance and process identity.
- Deterministic rules create candidate findings and evidence references.
- Evidence validation checks event references and explicit proof criteria.
- Optional AI investigation operates through authorized, bounded read-only
  tools and cannot rewrite original evidence.

## Privacy defaults

- Current event processing is local, with no external model request.
- Imported logs can contain sensitive file paths, usernames, and domains.
- Future collectors should minimize collection and disclose dropped events.
- Cloud AI, invasive monitoring, and raw payload inspection require explicit
  user consent and clear handling and retention policies.
- No reported findings must not be presented as a clean bill of health when
  collection coverage is incomplete.

Flowveil is experimental and does not replace validated endpoint protection
or data loss prevention controls.

## Rust storage and import behavior

Normalized observations are stored locally in SQLite. Imports are transactional;
identical replays are idempotent and conflicting event IDs fail without replacing
evidence. New database and normalized-output files are owner-only on Unix. This
is not encryption or protection against an attacker modifying the database file.

The offline eslogger adapter retains selected process/file metadata and drops
arguments and environment variables. Original captures may still contain secrets;
the adapter does not modify or sanitize those source files. Provenance fields
describe the supplied source, not independently verified authenticity.

`FV-PRIV-002` accepts positive outbound byte observations after sensitive-file
activity, including on existing connections. Byte counts do not identify content.
Both rules require the same application, process instance, and capture session,
and skip explicitly failed or attempted operations. Path classification is
separate from stored observations; imported sensitivity labels are disclosed.

Reports identify legacy events without provenance and observed sequence gaps.
Total dropped events remain unknown. Neither an empty report nor zero observed
gaps establishes complete monitoring. Native collection and evidence attestation
remain unimplemented.
