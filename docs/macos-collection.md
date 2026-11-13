# macOS collection: developer import and native implementation

Flowveil currently provides an **offline eslogger importer**. It does not launch
eslogger, elevate privileges, install an extension, or collect network activity.
The parser is covered by synthetic fixtures; real-host capture validation is a
separate acceptance step.

## Developer capture

On a Mac that provides `/usr/bin/eslogger`, an authorized developer can manually
capture a small test session. Apple documents eslogger as a diagnostic utility
that requires superuser access and Full Disk Access for the responsible process.
Its output can change, and Apple explicitly says it is not intended as an
application integration. See [What's new in Endpoint Security](https://developer.apple.com/videos/play/wwdc2022/110345/).

In a terminal on that Mac:

```bash
umask 077
mkdir -p captures
sudo /usr/bin/eslogger exec fork exit open > captures/capture.json
```

Exercise a controlled test application, then stop the capture with Ctrl-C.
The source capture is system-wide and can include command arguments, environment
variables, and private paths. Keep it local and use a short capture. The Flowveil
normalizer drops arguments and environment variables from its output, but does
not sanitize or delete the original capture.

```bash
flowveil normalize --input captures/capture.json \
  --output captures/events.jsonl --session mac-test-001
flowveil ingest --events captures/events.jsonl --db captures/events.sqlite
flowveil timeline --db captures/events.sqlite --format json
flowveil timeline --db captures/events.sqlite --app /path/to/test-executable
```

Use a new session ID for every distinct capture. Truncated JSON at capture end
causes normalization to fail, without publishing partial output. Preserve the
original evidence and diagnose it separately rather than silently dropping data.

Only exec, fork, exit, and open are accepted. Events are assigned to executable
paths, with parent identity recorded separately. There is no automatic app-bundle
or helper-process aggregation. An open is not a verified read. Sequence gaps
are observations of incomplete input, not a total lost-event count.

## Real-host adapter acceptance

Use disposable test files with no real secrets. Record the macOS version and
eslogger version/schema alongside the capture. Check:

1. The intended executable appears in `exec.target` after launch.
2. File opens name the expected path and process generation.
3. Fork events identify the child and its parent; exit records preserve wait status.
4. Arguments and environment values appear in neither normalized events nor reports.
5. Restarting the capture uses a new session ID; malformed input fails atomically.
6. Empty findings and missing network coverage are reported without claiming safety.

The supplied synthetic fixture exercises parsing and minimization. It does not
replace these checks on a real Mac.

## Production native collectors

Implement Endpoint Security notifications for process and file activity in a
signed, entitled native integration. Apple describes the signing, entitlement,
installation, and Full Disk Access requirements in
[Monitoring system events](https://developer.apple.com/documentation/endpointsecurity/monitoring-system-events-with-endpoint-security).

Implement network flow observations with Network Extension and join them using
source process audit tokens. The APIs and deployment model are documented in
[Content filter providers](https://developer.apple.com/documentation/networkextension/content-filter-providers)
and [sourceProcessAuditToken](https://developer.apple.com/documentation/networkextension/nefilterflow/sourceprocessaudittoken).

The native collector milestone must validate, on real hardware:

- Stable process identities across PID reuse and exec; explicit helper attribution.
- Connection attempt versus success, IPv4/IPv6 and supported transports.
- Outbound byte deltas on existing connections, with defined observation intervals.
- Permission denial, missing capabilities, bounded queues, cancellation, and loss accounting.
- A controlled test application accessing a dummy sensitive file and contacting a local test server.

A file observation followed by a connection or byte count remains a candidate
pattern. Verified content transfer requires additional evidence. Linux adapters
will implement the same event semantics behind their own platform collector.
