![Flowveil — See what your AI does on your computer.](docs/assets/flowveil.svg)

**Did your AI agent access more than it needed to?**

Flowveil is a local activity monitor for AI agents. It follows an agent and the
programs it starts, so you can check which files they accessed and where they
connected. It works across agents without a plugin for each one.

[Get started](#get-started) · [macOS](#background-monitor-on-macos) · [Linux](#record-a-command-on-linux) · [Review activity](#review-activity) · [Privacy](#privacy-and-storage) · [Contribute](#contributing)

## What Flowveil can tell you

Permissions tell you what an agent *can* access. Its chat history can leave out
work done by other programs. Flowveil gives you a second view of the task, based
on activity the operating system observed.

| Question | Where to look |
| --- | --- |
| What did I ask when this happened? | Each card in **Alerts** shows the [prompt preview](docs/cli.md#task-relevance) and how it was linked. If the trigger is unclear, review candidate prompts from the same process or see why no preview is available. |
| Which prompt requested this tool? | Choose **Connect Codex** or set up Claude Code in [Prompt timeline](docs/cli.md#prompt-timeline). In [Prompt audit](docs/cli.md#prompt-audit), choose **View evidence** under a prompt to see the step behind its highlight. |
| Did a task reach outside its project? | Choose **Start task…** in the macOS menu, select a folder and review newly observed open files by agent. |
| What if a file was opened between samples? | [Prompt timeline](docs/cli.md#prompt-timeline) shows supported tools’ target paths and whether a matching file appeared in an OS sample. |
| Which activity deserves a closer look? | Open Alerts for a reason, the observations behind it and a suggested check. |
| What changed in my project? | Compare file sizes and timestamps, see additions and removals, and check which monitored processes had the same path open. |
| Why is the agent connecting to localhost? | Look up the listening program behind an observed loopback endpoint and spot possible proxies. |
| Which program touched a file? | Follow a file event to its process, parent, and session. |
| Did it read private data? | Mark sensitive paths and review successful reads with measured byte counts. |
| Did the same process connect or send data afterward? | Open a finding to inspect the file and network events together. |
| What could the monitor have missed? | Check the capture scope, stop reason, and known gaps before drawing conclusions. |

**You decide what belongs in the task.** Agent hooks can associate a tool
request with a prompt. Process and timing matches only suggest a relationship
to an open file or connection. Flowveil cannot infer intent or establish
what bytes crossed the network. It does not block actions.

## Get started

Flowveil is an early preview. Choose a workflow based on the evidence you need.

| Workflow | Platform | Output |
| --- | --- | --- |
| [Use the menu bar](docs/cli.md#macos-menu-bar) | macOS 13+ | Active target count, dashboard shortcuts, pause and resume, optional launch at login |
| [Follow agents across restarts](#background-monitor-on-macos) | macOS | A background dashboard for selected executable paths, including new instances |
| [Watch a running process](#watch-a-running-agent-on-macos) | macOS | Live charts of visible open files, processes, and connected TCP peers |
| [Record a command](#record-a-command-on-linux) | Linux x86_64 | A time-limited recording with process events and supported file and socket operations |
| [Review an existing recording](#review-activity) | macOS and Linux | An offline HTML report, JSON for automation, or a text timeline |

**When is monitoring active?** You choose when to start it. Use `monitor`
to keep watching across agent restarts, or `watch` and `record` for a single
time-limited session. Flowveil cannot reconstruct earlier activity from chat
history. Installing the CLI leaves monitoring off.

### Install

From a checkout, install [stable Rust and Cargo](https://www.rust-lang.org/tools/install)
and a C compiler for bundled SQLite. Run these commands from the repository root.

```sh
cargo install --path apps/flowveil-cli --locked
flowveil doctor
```

Alternatively, [download a development build](docs/downloads.md) for your platform.
Use `./flowveil` from the extracted directory. Check the build's commit for the
features you need. The [static Linux build](docs/development.md#single-file-linux-build)
also runs on machines without a Rust toolchain.

### Open your first report

Run this from the checkout to check the viewer without monitoring a live agent.
It reads synthetic events and needs no special permissions.

```sh
mkdir -p captures
flowveil report --events samples/synthetic-agent-audit.jsonl \
  --sensitive-path /synthetic/private --output captures/review.html
```

Open `captures/review.html` in a browser. **Sensitive reads** should show three
reads and **Findings** should show one candidate. Select **View in timeline**
to inspect the events behind a result. Select a bar on the timeline to narrow
the event table to that interval. Choose a fresh output name for each run.
Flowveil leaves existing reports and recordings intact.

The macOS menu and desktop notifications follow your Mac’s preferred language.
The dashboard and reports follow the browser’s preferred language. Chinese
locales use Simplified Chinese. Other locales use English. Paths, identifiers
and raw events stay in their original form.

## Background monitor on macOS

Start the monitor once to follow an agent across launches. Set `AGENT_EXECUTABLE`
to the absolute path of its native executable. Repeat `--executable` to follow
more than one program. The agent can already be running or start later.
To find the executable of a running agent, look up its PID in Activity Monitor
and run `ps -ww -p PID -o comm=` with that number. Check the path before
selecting it, especially if the agent uses a shared interpreter.

```sh
mkdir -p captures
flowveil monitor start --executable "${AGENT_EXECUTABLE:?Set AGENT_EXECUTABLE first}" \
  --workspace "$PWD" --baseline captures/baseline.sqlite --output captures/monitor
flowveil monitor status --output captures/monitor
open captures/monitor/index.html
```

The monitor waits when no target is running and follows matching programs
and their children across launches. The CLI alone leaves login items unchanged.

<img src="docs/assets/flowveil-icon.svg" width="64" align="left" alt="Flowveil app icon">

**Keep Flowveil in the menu bar.** On macOS 13 or later, you can install the
native menu from a checkout and start monitoring at login. Use this workflow
instead of starting a second monitor for the same targets. It requires Swift 6
command line tools, Python 3 and the Rust build prerequisites.

```sh
mkdir -p captures
python3 tools/install-menu.py install --login \
  --executable "${AGENT_EXECUTABLE:?Set AGENT_EXECUTABLE first}" \
  --workspace "$PWD" --output captures/menu
```

Look for the Flowveil mark and active target count in the menu bar. Open
the dashboard, inspect sessions or pause monitoring there. Uncheck
**Launch at login** to disable automatic startup. [Setup and removal](docs/cli.md#macos-menu-bar)

**Review one task.** Choose **Start task…** before giving your agent work.
Select the project folder, then choose **End task and view report** when
the work is done. Flowveil highlights sensitive paths and files outside the
folder, including paths seen on previous days. The [task report](docs/cli.md#task-scope)
covers all monitored agents during that interval, so concurrent work can
appear together. It stays on your Mac and requires no model calls.

The local dashboard opens on **Overview** with highlights from the current
monitor day. Switch between **Prompt audit**, **Sessions**, **Activity**,
**Files**, **Network**, **Resources**, **Alerts** and **Settings** from the same offline report.
Choose **All activity** in the task summary to see older retained groups.

**Know which activity needs attention.** With prompt previews enabled,
Flowveil can flag an edit requested during read-only work or a connection
observed during a network restriction. Each card shows the evidence and
its limits. Routine launches, CPU spikes and bulk file changes stay out
of your unread count. [How risk is assessed](docs/cli.md#alert-center)

**Review one prompt at a time.** In [Prompt audit](docs/cli.md#prompt-audit),
open **With alerts** to see which steps triggered a warning in each turn.
Even when Alerts groups repeated warnings, each turn keeps its own evidence.
Choose **Why linked** to check the match. With previews enabled, **Possible
deviations** highlights actions worth checking against your instructions.
These checks run locally without a model.

**Check for missing prompts.** In **Prompt audit**, check how many alerts
have a linked prompt and how many rely on timing alone. Select **Inspect
gaps** to see why a link is missing. Each supported agent shows the prompt
and tool events the monitor actually received.

**Pick up after a restart.** The macOS menu keeps [unread alerts](docs/cli.md#unread-alerts)
from earlier runs. Open the original report to review the evidence, then
mark the alert read in the live dashboard. Earlier alerts never trigger
a second desktop notification just because the monitor restarted.

**Follow a task across processes.** Open **Sessions** for a timeline
of observed programs, open files, workspace changes, connections and alerts.
Sessions are estimated from process branches. Their time spans cover the
retained observations. [How sessions are grouped](docs/cli.md#estimated-sessions)

**Tell Flowveil when it got an alert wrong.** In the live **Alerts** view,
judge the action and its prompt link separately. You can flag a wrong prompt
even when the action deserves attention. [Feedback](docs/cli.md#alert-feedback)
stays on your machine. A one-time decision never silences future alerts.

**Reduce repeat alerts.** Start with `--trust-store captures/trusted-files.json`
and confirm **Always expected** for an eligible repeated launch. Flowveil
keeps the evidence and groups future matches under **Expected**. Revoke a
rule in **Settings**. [How rules work](docs/cli.md#expected-launch-rules)

**Get notified while the dashboard is closed.** Add `--notify` to
`monitor start` on macOS, or run `flowveil monitor notifications --output
captures/monitor on`. New high-priority groups can trigger a generic desktop
notification. Open **Alerts** to see the evidence and decide what to do.
[Detection rules and notification controls](docs/cli.md#alert-center)

**Find the busiest agent.** Under **Resources**, select CPU, resident
memory, disk reads or disk writes to see a trend. Choose an application
to isolate its monitored process tree. [How rates are calculated](docs/cli.md#resource-usage)

**See what changed on disk.** Add `--audit-workspace` alongside
`--workspace "$PWD"` at startup. Open **Files → Workspace changes** to inspect
added, changed and removed files. Filter for sensitive paths or paths seen
open in a monitored process. Flowveil compares metadata without reading
file contents. Changes made by you or other programs can also appear.
[Scope and comparison limits](docs/cli.md#workspace-changes)

**Identify local TCP peers.** Open **Network → TCP connections** to see which local
program was listening on a sampled loopback address. Flowveil flags possible
proxies by process name. The destination beyond a proxy stays unknown.

**Understand a task at a glance.** **Task summary** explains likely
activities using process chains. See which files were open and which
TCP peers appeared, then jump to the supporting observation in replay.
Choose **All activity** to include groups whose purpose is unknown.
[How task summaries work](docs/cli.md#task-summary)

**Spot repeated work.** Open **Alerts → Repeated activity** to see when the same
parent process chain repeatedly launches a program. Expand a group to
inspect timestamps, process IDs, open paths and TCP peers observed together.
You can set aside a batch or mute repeats in this tab. Repetition
alone cannot identify a failed request, an infinite loop or token usage.
[How repeat detection works](docs/cli.md#repeated-activity)

**Replay recent activity.** Open **Activity → Activity replay** to step through process,
file and network changes, including familiar actions. Choose an application,
play the timeline or expand **View evidence** to check the timestamps,
process chain and resources behind each explanation. [How replay works](docs/cli.md#activity-replay)
describes the local rules and sampling limits.

**Read yesterday’s report.** Select **Daily report** in the dashboard or
open `captures/monitor/daily.html`. See which applications recorded new
activity, when it appeared, how many outside paths were in temporary or
cache directories, and which sensitive path matches warrant a closer look.
Use **Print / PDF** for a copy of the selected day. Add
`--daily-store captures/agent-days.json` to keep [seven days of local
summaries](docs/cli.md#daily-activity-report) across monitor restarts.

**Check target coverage.** Open **Settings** to distinguish idle apps,
installation issues and sampling failures. A software update can move an executable. For installs
with a `current` link to `releases/VERSION`, [opt into release tracking](docs/cli.md#background-monitor-on-macos)
with `--follow-releases`. The default keeps each selected path fixed.

**Start with Activity summary.** See which programs, outside paths and TCP
peers were new during the monitored part of the local day. Open **Process
chains** to follow an agent to a child process. **Sensitive paths** highlights
open files with credential-like names. **File → TCP** shows when the same
process gained a visible TCP peer within 30 seconds of a match. This sequence
alone cannot confirm a read or transfer. [Add your own sensitive paths](docs/cli.md#activity-summary-and-process-chains)
with `--sensitive-path`. The summary uses local rules and requires no model.

**Review by priority.** Select a priority to inspect the evidence. Sensitive
paths with a later non-loopback TCP peer appear first. Repeated temporary
and cache paths are grouped by program, parent chain and directory in
**Routine**. Bursts of local TCP peers share a review row with expandable process
and port details. **Monitor health** separates estimated sleep time from
gaps while awake and shows failed samples separately.

To enable **Trust exact file** and **Undo trust**, add
`--trust-store captures/trusted-files.json` to the start command. This enables
a local write-only listener for changes to exact executable/file pairs.
[Review priorities and trust controls](docs/cli.md#review-priorities-and-trust-controls)
explains the matching rules and privacy tradeoffs.

**Activity review.** The first complete snapshot for each agent
sets a starting point. Later discoveries show the program, PID, time and
resource to check. **Outside workspace** also shows files already open when
monitoring began. Set `--workspace` to the project the agent is working on.
Repeat it to include other directories.

**Behavior baseline** compares the latest counts with 7-day and 30-day
averages and shows how much history is available. Reuse the private
`--baseline` file across restarts or omit it for memory-only comparisons.
The dashboard retains the latest snapshot, up to 600 samples, 12 recent file
appearances and 100 discoveries from this run.
[Review and retention](docs/cli.md#review-and-retention) explains the limits.

Use **Activity over time** to switch from totals to entries that appeared or
disappeared between samples. Select a program or PID, then choose a file type
or TCP port to inspect the matching paths or peers in the latest snapshot.
[Dashboard controls](docs/cli.md#explore-the-dashboard) work offline in both
macOS modes.

**Check your scope.** Selecting a shared interpreter can include unrelated
programs. If your agent runs inside one, use [single-PID watching](#watch-a-running-agent-on-macos)
to limit collection. Multiple conversations can share one process.

Use the same output directory to control a running monitor. These commands
leave the monitored applications running.

| Action | Command |
| --- | --- |
| Pause sampling | `flowveil monitor pause --output captures/monitor` |
| Resume sampling | `flowveil monitor resume --output captures/monitor` |
| Stop and keep the final dashboard | `flowveil monitor stop --output captures/monitor` |

See [background monitoring](docs/cli.md#background-monitor-on-macos) for
target selection, dashboard states, and file exclusions.

## Watch a running agent on macOS

Find the agent in Activity Monitor and set `AGENT_PID` to its process ID.
Select the specific process if several agents share an interpreter.

```sh
mkdir -p captures
flowveil watch --pid "${AGENT_PID:?Set AGENT_PID first}" \
  --duration 300 --output captures/activity
```

Open `captures/activity/index.html` while the watcher runs. Both macOS modes
sample activity about every two seconds. The dashboard refreshes automatically.
Toggle a chart series or use the arrow keys to inspect a point in time.
The page keeps the latest snapshot, recent file appearances, and a history of counts.

The single-PID watcher follows the selected process and its descendants
for up to an hour.
Stopping it leaves the agent running. If the agent restarts, select its new PID.
Brief activity can fall between samples. An open file alone cannot confirm a
read, and an established connection cannot confirm a transfer.

For process and file-open events from a separate capture, see the
[macOS import guide](docs/macos-collection.md). The `eslogger` adapter accepts
process lifecycle and file-open records. Live snapshots stay separate from
the offline audit pipeline.

## Record a command on Linux

The experimental recorder supports Linux x86_64 with GNU or musl, kernel 5.6+
and permission to inspect a child process. Check local support first.

```sh
flowveil doctor --probe
```

Use a noninteractive command you own. Replace the command and arguments after
`--` with the invocation you want to inspect.

> **The recorder controls the command it launches.** A timeout, interrupt, or
> task limit stops that command and its descendants. A saved recording can
> include a failed or interrupted run. Check the stop reason and exit status.

```sh
mkdir -p captures
flowveil record --output captures/session --duration 300 -- /path/to/agent
```

The recording directory contains `events.jsonl` and `session.json`. The
recorder observes selected system calls. See [Linux coverage and limits](docs/linux-collection.md)
for supported operations, permissions, and cancellation behavior.

## Review activity

Set `SENSITIVE_PATH` to the absolute path of a private file or directory. Repeat
`--sensitive-path` to cover additional locations. You can change these paths and
run the audit again without altering the recording.

```sh
flowveil timeline --capture captures/session --limit 20
flowveil audit --capture captures/session \
  --sensitive-path "${SENSITIVE_PATH:?Set SENSITIVE_PATH first}" --format json
flowveil report --capture captures/session \
  --sensitive-path "${SENSITIVE_PATH:?Set SENSITIVE_PATH first}" --output captures/session.html
```

1. **Check coverage.** Confirm the recording spans the task. Look for early
   stops, missing metadata, and unsupported operations.
2. **Check sensitive reads.** Each entry represents a successful read of at
   least one byte from a marked path. Reads appear even without network activity.
3. **Inspect findings.** The default rules relate sensitive file activity to
   a later connection or outbound send within 30 seconds. Events must share
   the same application, process instance, and session. Adjust `--window` to
   change the interval.
4. **Decide what to change.** Follow the linked events to the responsible
   program. If its access was unnecessary, review its permissions and workspace
   scope before the next run.

A finding can start with a file open. Only a measured read confirms that bytes
were read. A later send tells you how much data moved when a byte count is
available. The contents remain unknown. An empty findings list can also reflect
limited coverage.

## Privacy and storage

Flowveil runs locally. Collection and analysis require no account, model calls,
or cloud service. The HTML viewer embeds its assets. By default it makes
no network requests. Optional local controls send rule changes, alert
feedback, read marks and notification settings to the monitor over loopback.
The programs you monitor retain their own network access.

- **Exclude routine activity before saving.** Pass `--allowlist FILE` to
  `monitor start`, `watch`, `record`, or `normalize`. [File exclusions](docs/cli.md#file-exclusions-before-recording)
  can match exact paths or paths scoped to a specific executable. Review the
  [bundled rules](samples/agent-allowlist.json) before enabling them. Exclusions
  affect future output. A sensitive-path rule cannot recover an excluded event.
- **Choose prompt visibility.** Prompt collection starts off. Metadata mode
  records tool names and timing. Preview mode can save up to 160 characters
  of each new prompt and selected tool file paths in local HTML. File names
  can reveal private information. Masking can miss sensitive text.
- **Keep recordings private.** The OS collectors omit chat history, command
  arguments, file contents, and network payloads. Reports can still reveal
  file paths, process identities, and network addresses. Keep raw captures
  and reports out of public issues.
- **Choose what to retain.** You can audit recordings directly. Use [SQLite](docs/cli.md#import-and-replay)
  for optional local history. Reimporting identical events is safe. Conflicting
  event IDs reject the import. See [resource limits](docs/cli.md#resource-limits)
  for input, storage, and report budgets.

## Architecture

The Rust workspace separates platform collection from event validation,
detection, and storage. The CLI connects these components and renders both
the macOS dashboard and the offline evidence report.

| Component | Responsibility |
| --- | --- |
| [CLI](apps/flowveil-cli) | Commands, live snapshots, and local reports |
| [Collectors](crates/flowveil-collectors) | Linux capture, import adapters, inventory, and file exclusions |
| [Events](crates/flowveil-events) | Typed events, identity, provenance, and validation |
| [Detection](crates/flowveil-detection) | Sensitive reads and time-based correlations with event references |
| [Storage](crates/flowveil-storage) | Optional embedded SQLite history |

Read the [architecture guide](docs/architecture.md), [event schema](docs/events.md),
and [design decision](docs/adr/0001-rust-runtime-auditing-architecture.md) for the
data model and implementation boundaries.

## Documentation

- [CLI reference](docs/cli.md) · [Offline reports](docs/evidence-report.md) · [Audit validation](docs/agent-audit-pilot.md)
- [macOS collection](docs/macos-collection.md) · [Linux recording](docs/linux-collection.md) · [Security model](docs/security-model.md)
- [Build and test](docs/development.md) · [Download development builds](docs/downloads.md)

## Roadmap

Current priorities include broader native macOS coverage, clearer attribution
across helper processes, and controls for recording integrity and retention.
These capabilities are still in development.

## Contributing

Follow the [contribution guide](CONTRIBUTING.md) for build and test commands.
For changes to detection, include the evidence behind each finding and tests for
activity that should stay unflagged. Use synthetic data for regression tests.

Report suspected vulnerabilities privately through the [security policy](SECURITY.md).

## License

Flowveil is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE).
