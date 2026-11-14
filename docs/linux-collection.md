# Linux command capture

`flowveil record` is a short, explicit diagnostic session for a command you
launch. It uses the Rust binary directly and needs no daemon, network service,
account, `strace` installation or SQLite database.

## Requirements and scope

The current implementation supports Linux x86_64 (GNU or musl), kernel 5.6 or newer, and
permission to trace an owned child and duplicate its descriptors with
`pidfd_getfd`. Container seccomp and host ptrace policy can deny these operations.
Flowveil checks access at startup and reports the failure; it does not escalate
privileges or change system policy. `flowveil doctor --probe` runs a bounded
`/bin/true` check without saving events; target-specific permissions may differ.
macOS, ARM, 32-bit and x32 native recording
are not implemented. Recording bundles can still be analyzed on other platforms.

When the kernel supports `PIDFD_THREAD` (Linux 6.9+), descriptor copies address
the actual stopped thread. This supports private thread descriptor tables and
threads that outlive their group leader. Older kernels use the leader's table
and verify it against the stopped thread; incompatible private tables or an
exited leader can therefore omit file/socket observations. Detected omissions
remain explicit. Termination always uses the original whole-process ownership
handles, independently of these short-lived metadata handles.

Only the requested command and descendants created while tracing are included.
Existing applications, unrelated processes, system-wide activity and remote
services are outside scope. Recording is not a sandbox or a policy-enforcement
boundary. Tracing changes execution behavior, including privilege transitions;
set-user-ID, set-group-ID and file-capability commands are outside the supported
scope. Use ordinary commands running under your current account.

```bash
flowveil record --output my-capture --duration 30 -- /path/to/command --its-option
flowveil timeline --capture my-capture --limit 20
flowveil audit --capture my-capture --sensitive-path /absolute/private/path --format json
```

The command is launched directly; use `/bin/sh -c ...` explicitly if shell syntax
is needed. Arguments and environment variables are not retained in the recording.
Paths may still contain identifying or sensitive information. Stdin is closed,
and target stdout and stderr go to Flowveil's stderr. Interactive terminal/job
control is unsupported. A job-control stop fails the capture and terminates the
owned tasks instead of silently resuming a command meant to remain stopped.

## What is observed

| Observation | Current source and interpretation |
| --- | --- |
| Process exec, fork, exit | ptrace lifecycle notifications and wait status; threads share their process instance |
| File opens | `open`, `openat`, `openat2`, `creat`; open flags and normalized read capability; a successful open is not a confirmed read |
| File read/write operations | `read`, `write`, vectored and positioned variants; byte count is the syscall return value |
| IPv4/IPv6 connection | `connect`; success, failure and in-progress attempts are distinct |
| Socket byte transfer | read/write variants, `sendto`, `sendmsg`, `recvfrom`, `recvmsg` on supported Internet sockets |
| Existing/inherited/duplicated connections | Descriptor metadata and socket peer are checked at the operation boundary; a new connect is not required |
| Unconnected UDP send | Destination address comes from the send syscall; return bytes are not proof of receipt |

The collector copies no file contents or network payloads. Remote memory reads
are restricted to bounded paths and socket-address metadata. Descriptor copies
are used only for file/socket metadata, without reading buffers, changing file
offsets, or consuming queued network data. Source addresses are numeric; the
collector performs no DNS lookup. The command itself can make its usual network
requests.

Write-only and `O_PATH` opens remain in the timeline with `read_capable=false`.
They do not trigger the sensitive-file correlation rules. A later actual read
is evaluated separately; a read-capable open alone still does not prove a read.

`source.synthetic` is false for native observations. Each session has a generated
ID and monotonically increasing source sequence. Each observed process lifetime
gets a distinct session-scoped instance; its threads and subsequent execs share
that instance and a stable kernel ownership handle. PID reuse within one kernel
start-tick interval cannot reuse a retired instance. Thread-group PID and kernel
start ticks remain observation metadata; `thread_id` identifies the observed
task. Application ID is the executable path, not a verified application
bundle. Parent relationships are metadata, not proof of cross-process data flow.
New children remain at their initial stop until their creator notification is
handled, even when the child stop arrives first. This preserves short-lived
processes and their parent context. If all known creators disappear before a
notification is available, remaining initial stops are released with a recorded
metadata omission instead of waiting forever for a departed creator.
If a child itself dies before its creation context is resolved, capture fails
and cleans up the owned tasks. It does not use a later creator notification to
look up a numeric task ID whose lifetime has already ended.
Timestamps are tracer observations, not an atomic ordering of all target threads.
They use the capture's initial UTC anchor plus monotonic elapsed time, including
the manifest finish time. A wall-clock adjustment during capture therefore does
not reverse observations or distort a detection window; the initial clock's
accuracy is not independently established. Events declare this timestamp basis.

## Coverage boundaries

Explicit `CLONE_UNTRACED` requests in `clone` or `clone3` fail capture at the
syscall-entry stop, before that request resumes. Otherwise an untraced child
could outlive the recording deadline without entering the owned-task map.
The `clone3` flags come from target memory, which another thread can change;
this check does not turn diagnostic tracing into an adversarial sandbox. Work
launched through an already-running service is also outside the traced tree.
Cleanup guarantees concern the processes held by the collector, not every
possible effect or indirectly launched process of the command.

Memory-mapped access, `io_uring`, `sendfile`, `splice`, batched message syscalls,
Unix-domain sockets and unconnected receive endpoints are outside this version's
coverage. Unsupported operations do not each increment the omission counter.
Non-UTF8 paths, unavailable process/descriptor metadata, or detected concurrent
FD/peer changes can omit observations and increment `metadata_failures`.
Concurrent application activity can still race observation; this is not complete
or tamper-resistant monitoring.

A task can exit after its stop is delivered but before its metadata is read,
for example when another thread exits the process or executes a new image.
These vanished stops are counted as omissions while the collector drains the
terminal status and retains earlier evidence. A missing task or `/proc` entry is
treated this way only when a kernel check also confirms that specific owned stop
is gone; an error looking up a child cannot stand in for its creator's status.
Other metadata failures are not silently reclassified as exits.

A byte delta describes the kernel's return value, including sends on encrypted
connections. It does not identify the bytes, prove remote receipt, decrypt
traffic, or demonstrate that a previously accessed file supplied that traffic.
Both detection rules therefore remain candidates with explicit limitations.

Tracing interrupts the command at syscall boundaries and changes timing. A busy
program can slow substantially. Briefly duplicated descriptors can delay their
final close. Use short sessions on a selected command and measure representative
workloads; a single binary and bounded buffers do not imply negligible overhead.
For multiple tracked tasks, the worker polls one rotating task before the global
wait so busy threads cannot indefinitely dominate delivery of ready stops. It
handles each returned status immediately, without retaining a queue of retired
numeric task IDs.

## Limits, stopping and cleanup

The defaults are 30 seconds, 128 simultaneous processes/threads, 20,000 events,
16 MiB encoded events and a 256 KiB record cap. Duration can be set to 1–3600
seconds with `--duration`; `--max-tasks` accepts 1–1024. Global `--max-events` and
`--max-bytes` control output admission.

A deadline, Ctrl+C/SIGINT, SIGTERM, SIGHUP or task limit terminates the owned
command tree and saves an explicit `duration_limit`, `cancelled` or `task_limit`
status. Natural completion records `exited`. Target exit code/signal are separate
from Flowveil's exit status: saving a recording returns 0 even when the target
failed or was cut off. Findings never imply that a cutoff recording is complete.

Event/byte budget, permission, unsupported architecture, job-control or I/O
failures return 2, terminate owned tasks and discard the temporary output. A
bounded channel prevents an unresponsive consumer from holding a command forever.
Stable pidfds address individual owned processes during termination, and the worker
waits only for its own children. `PTRACE_O_EXITKILL` also terminates tracees if the
worker exits. The collector does not send cleanup signals to unrelated PIDs.
A parent-thread death signal covers ordinary command startup before EXITKILL is
armed; the child also checks that its original parent is still present before
exec. Linux can clear that signal during privilege-changing exec or credential
changes, another reason those targets are outside the supported scope.

## Recording format and analysis

A recording is a directory created with mode 0700 containing:

- `events.jsonl`: schema 1.1 normalized events, mode 0600.
- `session.json`: format 1.0 manifest, limits, final capture summary, event byte
  length and SHA-256, mode 0600.

The private temporary directory is synced and atomically renamed without
replacing any existing file, directory or symlink. Abruptly killing the recorder
can leave a hidden `.flowveil-*` temporary directory. It is not a successfully
published recording. A filesystem/durability failure after publication is
reported with the saved path.

`audit --capture` and `timeline --capture` validate the complete bounded bundle
before filtering. They retain the manifest in coverage even for an empty result.
Both bundle components must be regular files; pipes, devices and directories
are rejected. Unix readers use nonblocking open before checking the actual file
handle, so a substituted FIFO cannot make bundle admission wait for a writer.
A changed event count, sequence, source, length or digest fails the read. This is
internal consistency checking: someone who can rewrite both files can forge a
consistent bundle, and zero detected omissions does not establish completeness.

SQLite remains optional. Importing only `events.jsonl` preserves event payloads
but currently omits the separate stop/omission manifest. Keep the bundle and use
`--capture` when those details matter; there is no automatic import or retention
service.

## Validation

Native tests use temporary files and IPv4/IPv6 loopback TCP/UDP traffic. They check new
and existing connections, duplicated descriptors, FD reuse, failed operations,
paths and socket addresses ending immediately before an unmapped memory page,
threads/non-leader exec, child stops preceding parent notifications, simulated
PID/start-tick reuse, short-lived children, child/creator death before notification,
private thread descriptor tables and reads after the group leader exits,
forks, startup worker death, deadlines, cancellation, task limits, stalled
consumers and isolation from unrelated children. CLI tests verify real evidence
references, output privacy, corruption detection, publication races and rollback.
Linux CI runs these native tests. macOS CI checks portable readers and core
behavior; it is not evidence of native macOS collection.

The kernel interfaces are documented in [ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html),
[pidfd_getfd(2)](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html),
[pidfd_open(2)](https://man7.org/linux/man-pages/man2/pidfd_open.2.html), and
[PR_SET_PDEATHSIG(2)](https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html).
