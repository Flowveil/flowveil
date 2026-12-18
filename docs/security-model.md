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

Finding IDs are deterministic references derived from the rule and its two
evidence IDs, with explicit byte-length boundaries and 128 bits of SHA-256.
They are identifiers, not authenticity proofs. This replaces the earlier
colon-concatenated short IDs, which could give different evidence pairs the same
identifier when event IDs contained colons. Previously saved reports retain
their original IDs; re-auditing creates IDs using the current scheme.

## Trust boundaries

- Collectors report observations and their capability gaps.
- Normalized events retain source claims and validated process-identity relationships; authenticity is not independently established.
- Deterministic rules create candidate findings and evidence references.
- Evidence validation checks event references and explicit proof criteria.
- Optional AI investigation operates through authorized, bounded read-only
  tools and cannot rewrite original evidence.

## Privacy defaults

- Current event processing is local, with no external model request.
- Imported logs can contain sensitive file paths, usernames, and domains.
- Linux command capture retains metadata and discloses detected omissions and termination; total missed activity remains unknown.
- Cloud AI, invasive monitoring, and raw payload inspection require explicit
  user consent and clear handling and retention policies.
- No reported findings must not be presented as a clean bill of health when
  collection coverage is incomplete.

Flowveil is experimental and does not replace validated endpoint protection
or data loss prevention controls.

The macOS monitor compares observations locally. A familiar resource can still
be used inappropriately. A new resource or a path outside a workspace can be
expected. The monitor cannot infer intent or confirm transfers from snapshots.
Keep the dashboard private because it includes readable workspace paths and
recent discoveries. The optional baseline file stores counts and unsalted
digests. Someone with the file can test guesses about known paths or addresses.
Replay also retains up to 512 observations, including visible file paths
inside and outside the workspace, process chains and TCP peers. File
exclusions apply before replay. Stopping the monitor leaves these details
in the private dashboard. The daily store receives no replay records.
Browser tab storage holds review IDs, expected replay IDs and display
preferences only.
The dashboard and evidence report save the language preference (`en` or
`zh-CN`) under `flowveil-language` in browser local storage when available.

The monitor’s `daily.html` and optional `--daily-store` contain application
display names, dates, sample windows and aggregate counts. Unknown programs
use their executable basenames. These records omit raw file paths, network
addresses, process IDs and control credentials. Keep both files private.
The seven-date retention window applies to the active monitor. Previously
saved reports and stopped monitor directories remain on disk.

The macOS monitor classifies path names after file exclusions. Its local
summary and time correlations are separate from the measured-read audit
rules. A path hint can be wrong, and a visible TCP peer may be local or
inbound. The HTML retains up to 64 recent sensitive path observations from
the current local day, including process chains and any associated peer.
This detail is never written into the baseline database.

With `--trust-store`, the worker listens on a random port on `127.0.0.1`.
The dashboard sends the run token, action and rule fingerprint on an explicit
click. Requests require a matching host, a null browser origin and a valid
per-run token. A null origin alone cannot authenticate a local file. Only
currently eligible pairs can be added, and only stored rules can be removed.
The listener cannot return evidence or accept arbitrary paths. Someone with
access to the live HTML can obtain the token. Keep it private and never share
a running monitor's page. The rule store is user-controlled and unencrypted.
An executable path does not authenticate the program occupying that path.
Enable `--follow-releases` only for installation trees whose update mechanism
you trust. A writer to that tree can change which release is selected.
The dashboard shows the release directory name for versioned targets.
Flowveil never runs the linked program to identify it.

## Rust storage and import behavior

Normalized observations stay in local files, with optional SQLite history. Imports are transactional;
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
and skip explicitly failed or attempted operations. An open whose normalized
mode explicitly forbids reading does not trigger either rule; missing mode
metadata remains unknown. Reads explicitly returning zero bytes are also
excluded, preserving earlier eligible access evidence instead of citing an
end-of-file check. Path classification is
separate from stored observations; imported sensitivity labels are disclosed.

Reports identify legacy events without provenance and observed sequence gaps.
Total dropped events remain unknown. Neither an empty report nor zero observed
gaps establishes complete monitoring. Evidence attestation remains unimplemented.

Linux command recording is opt-in and scoped to a command it starts. It does not
attach to pre-existing PIDs or change ptrace policy. A deadline or cancellation
terminates that command tree; the collector is not a sandbox and does not prevent
the command from performing its usual actions. Tracing changes timing, and briefly
holding duplicate file descriptors can affect their close lifetime. Signal and
job-control behavior differs from an interactive shell. The recording keeps
metadata only, while the command's own stdout/stderr remains visible on stderr.

Recording directories and files are owner-only and published without overwriting
existing paths. The manifest preserves explicit cutoffs and detected omissions,
even when a report filters out all events. Its SHA-256 detects inconsistency
between the two files; anyone who can rewrite both can forge a consistent bundle.
Keep the bundle for context: importing only `events.jsonl` into SQLite does not
currently import the separate stop/omission manifest.
