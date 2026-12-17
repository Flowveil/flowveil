# Local evidence report

`flowveil report` creates a standalone HTML investigation from the same validated
events and deterministic rules as `flowveil audit`. Open the resulting file in a
modern browser. It does not start a server, install a desktop application or
load assets from the internet.

Evidence labels display control and directional-formatting characters as visible
escapes. Search accepts the original strings or their displayed escapes. Metadata
dialogs use valid JSON escapes and preserve the original strings when parsed;
the embedded evidence itself is unchanged.

```bash
flowveil report --capture capture --sensitive-path /absolute/private/path --output report.html
flowveil report --events samples/synthetic-events.jsonl --output example.html
```

The output is a new owner-only file on Unix. Existing files are never replaced.
It contains the full admitted audit scope, including event metadata and coverage.
The default input limits still apply; the HTML itself has a separate 32 MiB cap,
overridden with `--max-report-bytes`. No partial artifact is published on a budget
or serialization failure.

## Inspect the result

- **Findings** lists candidate correlations with confidence, rule, sensitivity
  basis and limitations. Expand a finding to inspect the exact referenced events.
- **Sensitive reads** lists successful reads with positive byte counts that
  match a configured path or an imported high-sensitivity label. The report
  opens here when there are measured reads and no candidates. Use the event
  link to inspect the original observation. An open alone does not qualify,
  so macOS eslogger imports cannot establish a measured read.
- **Timeline** preserves the validated event order. Open an event for its full
  metadata, or jump to a finding's event and inspect surrounding context.
  The stacked chart groups file, network, and process events into at most 60
  UTC intervals. It follows the current filters across all pages. Select a bar
  or choose an interval from the menu to narrow the table. Click the same bar
  again or choose **All intervals** to restore the full filtered timeline.
  Bar heights count events, regardless of byte counts or success.
- **Processes** groups observed process instances within their sessions, shows
  executable identities and reported parents, and links to each process timeline.
- **Coverage & policy** preserves the audit scope, sensitive-path policy, known
  gaps, recording cutoffs and detected metadata omissions. Total missed activity
  remains unknown.

Application, search, event-type and process filters narrow the local view. They
cannot recover observations outside the exported scope and do not rerun rules.
Counts in the header describe the entire admitted scope; page counts describe
filtered results. Process summaries count that process's admitted events, even
when a search matched only one of them. Lists are paginated so a large recording
does not create a row for every event in the browser at once.

Evidence references remain the link back to observations. Sequence gaps and
recording metadata are not reconstructed from the visible page. A report with no
findings or a naturally exited command is not a verdict of safety. Opens do not
prove reads, byte counts do not identify content, and parent links do not prove
cross-process data transfer.

## Data and browser behavior

The HTML embeds normalized JSON, CSS and JavaScript. It contains the admitted
paths, identities and endpoints; share it only when you intend to share that
metadata. The viewer makes no HTTP requests, uses no analytics or remote fonts,
and does not read other local files. It displays resource paths and endpoints as
text rather than opening them automatically.

Untrusted event strings are escaped before embedding and inserted into the page
as text. A per-file Content Security Policy permits only the generated embedded
assets and denies network connections. These controls keep source strings from
becoming executable page markup; they do not verify source authenticity or
protect a report that someone can rewrite completely.

JavaScript cannot represent every unsigned 64-bit integer as an exact Number.
The viewer preserves large integer values as decimal strings for display, while
the embedded normalized JSON retains its numeric representation. Event metadata
notes this when applicable. Time columns use UTC display precision supported by
the browser; the original timestamp and source sequence remain in event metadata.

The file works without network access. A browser with modern JavaScript, BigInt,
and the HTML dialog element is required for interaction. The CLI text/JSON
commands remain available when a browser is not appropriate. Printing uses the
current visible view and page, not every event in the recording.
