# Security and evidence model

Flowveil supports runtime security investigation, not unsupported claims of
data exfiltration or compromise.

## Observations and conclusions

1. **Observed event:** a collector reports an action by a process or resource.
2. **Correlated behavior:** multiple observations satisfy a reproducible rule.
3. **Validated violation:** separate evidence supports a specific conclusion
   under explicit verification criteria.

The current rule, `FV-PRIV-001`, reports correlated candidate behavior: a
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
