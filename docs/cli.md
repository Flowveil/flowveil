# CLI reference

Build with `cargo build --workspace --locked`, or install with
`cargo install --path apps/flowveil-cli --locked`. Use `cargo run -p flowveil --`
in place of `flowveil` while developing. Python is no longer required.

Text output makes control and directional-formatting characters in evidence
visible as Unicode escapes; literal backslashes are doubled. JSON preserves the
original values. Copyable next-page arguments use POSIX-shell quoting. For a
cursor containing control characters, obtain the exact `next_after` from JSON
instead of copying its escaped text display.

An output pipe closed by its reader (for example, `flowveil timeline ... | head`)
ends quietly with status 0. Invalid inputs and other output failures still return
2; a broken pipe does not suppress a validation or recording failure.

| Command | Purpose |
| --- | --- |
| `monitor start --executable PATH --output DIR` | Follow matching macOS programs and their descendants across launches |
| `monitor ACTION --output DIR` | Control a running monitor with `status`, `pause`, `resume`, or `stop` |
| `watch --pid PID --output DIR [--duration SECONDS]` | Sample an existing macOS process tree into a local HTML dashboard |
| `record --output DIR [--duration SECONDS] -- COMMAND [ARGS...]` | Capture a new Linux command and descendants into a private bundle |
| `report --events PATH` / `--db PATH` / `--capture DIR --output PATH` | Export a standalone offline HTML evidence report |
| `demo [--format json]` | Audit bundled synthetic events |
| `doctor [--probe] [--format json]` | Report capabilities; optional bounded native access check |
| `scan [--root PATH] [--max-entries N] [--format json]` | Bounded application directory inventory; `--root` is repeatable |
| `normalize --input PATH --output PATH --session ID [--synthetic]` | Convert an offline eslogger capture to schema 1.1 JSONL |
| `ingest --events PATH --db PATH [--format json]` | Atomically import JSONL into SQLite |
| `migrate --db PATH [--max-db-bytes N]` | Transactionally upgrade an existing history for indexed queries |
| `audit --events PATH` / `audit --db PATH` / `audit --capture DIR` | Audit exactly one event source |
| `timeline --events PATH` / `timeline --db PATH` / `timeline --capture DIR` | Display ordered observations |

## Capability check

`doctor` reports compiled capabilities without launching a command. Add `--probe`
to run `/bin/true` for at most two seconds on supported Linux builds and check
owned-command tracing, descriptor access and syscall metadata. No recording is
saved; the probe admits at most 128 observations and 128 KiB of event metadata.
Its JSON `native_probe.status` is `available`, `failed` or `unsupported`, with a
reason. This checks that command in the current environment, not every target's
permissions or complete file/network coverage. Diagnostic status is reported in
the output; the doctor command itself returns 0 after reporting it.

## Application inventory

`scan` examines only immediate entries in the selected directories. It never
reads application manifests or executes their commands. The default cap is
20,000 filesystem entries, counting requested roots, unmatched entries and
repeated visits. Use `--max-entries N` to change it. `--max-bytes` caps the sum
of JSON-encoded application records and warning strings retained in memory;
it excludes report framing and static capability text. A limit failure returns
2 before any inventory output. Duplicate absolute paths share one retained
record. Paths that cannot be represented in UTF-8 are skipped with a warning.
The JSON includes `entries_examined` and the limits used; missing or inaccessible
roots remain explicit warnings, not evidence that no applications exist there.

## Background monitor on macOS

`flowveil monitor start --executable PATH --output DIRECTORY` starts a background
process for the current user. Supply an absolute executable path and a new
directory under an existing parent. Add `--foreground` to run attached to the
terminal. The CLI does not register a login item or change system permissions.
Only `--trust-store` enables a loopback port. Use the optional [menu app](#macos-menu-bar) to start monitoring when you log in.

By default the monitor resolves each `--executable` path once at startup and compares
it with the executable path reported by macOS for the current user's processes.
For programs launched through a symlink, the monitor also checks the running
executable image against the configured paths.
It follows all matching instances and their visible descendants. Matching
uses paths, so it cannot authenticate a binary or distinguish prompts. Select
the executable inside an app bundle. A script's process may appear under its
interpreter. Selecting that interpreter can include unrelated applications.
Use `watch --pid` to narrow the scope. **Target coverage** shows which configured
targets matched at the last successful process check. A waiting target has
yet to appear. A previously matched target can exit normally. Check a release
change or missing executable before relying on continued coverage.

For installations using `releases/VERSION/bin/agent` and a sibling `current`
symlink, add `--follow-releases` to `monitor start`. It applies to all selected
paths in this layout. Flowveil resolves `current` on each scan and accepts
only an immediate child of the same `releases` directory with the same
executable suffix. It rejects paths redirected through another symlink.
The original path remains selected. During an upgrade, a running previous
version and its replacement can both appear under one configured target.
A different resolved path gets its own baseline and exact-file trust rules.
Review path-specific exclusions when the installation changes.

Without this flag the monitor reports a changed release link and stays
pinned. For other installation layouts start a new monitor with the updated
path. Matching by filename alone could capture unrelated programs.

Open `DIRECTORY/index.html` locally. The monitor samples about every two seconds
and keeps up to 600 samples, the latest snapshot, and up to 12 recent file
appearances. It replaces the dashboard atomically. The same sampling limits as
`watch` apply. An open file cannot establish a read.

| Status | Meaning |
| --- | --- |
| Waiting | No target matched. The next scan can find new instances. |
| Sampling | At least one matching process was visible at the last check. |
| Paused | Collection is suspended. The last snapshot remains available. |
| Unavailable | A snapshot failed. The monitor retries and retains earlier observations. |
| Stopped | The monitor exited after a stop request. The final page remains on disk. |

Run `flowveil monitor status --output DIRECTORY` for the state, monitor PID,
observed process count, matched target count, notices and original resolved paths. Use `pause`, `resume`, or `stop` in
place of `status` to control it. The commands communicate through a local Unix
socket inside the owner-only output directory. Keep the directory in place
while the monitor runs. If the page stops updating, check `status` to verify
that the monitor is still reachable.

Use `--allowlist FILE` at startup to exclude routine file activity. These rules
remain fixed for the lifetime of the monitor. To change them, stop the
monitor and restart with a new output directory. Existing dashboards remain
private files until you remove them.

### macOS menu bar

The menu runs as the current user on macOS 13 or later. Build from a checkout
with stable Rust, Python 3 and Apple command line tools with Swift 6. Choose
the executable and an unused output directory under an existing parent.
Stop any earlier monitor using the same baseline, daily store or trust store
before installing. A single writer must own these stores.

```sh
mkdir -p captures
python3 tools/install-menu.py install --login \
  --executable "${AGENT_EXECUTABLE:?Set AGENT_EXECUTABLE first}" \
  --workspace "$PWD" --audit-workspace --output captures/menu \
  --baseline captures/menu.sqlite --daily-store captures/menu-days.json \
  --trust-store captures/menu-rules.json
```

The installer builds and locally signs `~/Applications/Flowveil.app`, saves
the monitor settings in `~/Library/Application Support/Flowveil/monitor.json`
and launches the app. It refuses to replace an existing app or configuration.
`--login` requests registration with the current user's macOS login items.
Without it the app still opens immediately. **Launch at login** changes
registration. If macOS requests approval, choose **Check Login Items**
to open System Settings. The app runs in the graphical login session.

Click the Flowveil mark in the menu bar to open the controls. If the mark
is hidden while Flowveil is running, open `~/Applications/Flowveil.app`
again in Finder or Spotlight. The menu appears at the pointer. This keeps
the current monitor and any paused state intact.

The menu uses the bundled CLI and the private control socket. It refreshes
about every ten seconds, including while the browser is closed. The number
next to the mark counts matching executable targets. A dot followed by a
second number shows unread alert groups. Red indicates high priority and
orange indicates other alerts. An exclamation mark indicates a sampling
error or a target configuration issue. An idle target is normal.
When an executable is missing at launch, the app reports the discrepancy
and starts with the available targets. If none are available it stays offline.

| Menu action | Effect |
| --- | --- |
| Open dashboard, Prompt audit, Sessions, Alert center, Daily report | Open the corresponding local report or view in the default browser |
| Unread alerts | Jump to the unread filter, with high-priority alerts first |
| Mark all read | Acknowledge current and carried-over alerts without removing their evidence |
| Start task… | Select a folder for one task. A dot appears next to the active count while the task is running. |
| Connect Codex… | Check Flowveil hook installation, Codex approval and capture mode in one window |
| Prompt timeline | Connect Codex, set up Claude Code, select a capture mode or open Prompt audit |
| Task scope | Inspect the live evidence and review count in Overview |
| End task and view report | Save and open the offline task report without stopping the monitor |
| Last task report | Reopen the last completed task in the current run |
| Pause monitoring / Resume monitoring | Suspend or resume sampling in the same run |
| Desktop notifications | Change delivery for this run. Set `--notify` at installation for the startup default. |
| Stop monitoring / Start monitoring | Finish the current report or start a fresh run. Enabled login items still start at the next login. |
| Show configuration | Reveal the folder containing the private settings file |
| Quit menu only | Leave the collector running. Opening the app again reattaches without resuming a paused collector. |

Repeat `--executable`, `--workspace` or `--sensitive-path` for multiple
entries. The installer also accepts `--allowlist`, `--follow-releases`
and `--notify`. Configuration paths are absolute. The file contains target
paths and startup options, so keep it private. Stop monitoring before
editing it and choose **Start monitoring** to reload. The menu and desktop
notifications follow the preferred macOS language.

The app uses `monitor start --archive-previous` to keep a stable dashboard
path. Only directories created with that option can be reused. An exclusive
file lock protects the active run. On restart a previous inactive directory
moves to a timestamped sibling before the next dashboard is created.
Unrelated directories and earlier unmanaged reports are refused. Archives
may contain private observations and are retained until you remove them.
Keep configuration, the allowlist and persistent stores outside the output
directory. The standard CLI still requires a fresh output directory.

For a compact status report without executable paths, use
`flowveil monitor status --json --output captures/menu`. To verify both
login registration and the configured monitor, run
`"$HOME/Applications/Flowveil.app/Contents/MacOS/Flowveil" --status`.
To remove the app, uncheck **Launch at login**, choose **Stop monitoring**,
then **Quit menu only**. Move the app to the Trash. Configuration, stores
and reports remain separate and can be retained for a future installation.
For a build without installation or login registration, run
`python3 tools/install-menu.py build target/Flowveil.app`.

### Prompt timeline

The optional adapters for [Codex](https://developers.openai.com/codex/hooks/)
and [Claude Code](https://code.claude.com/docs/en/hooks) listen for new hook
events. They do not read conversation files. All installed user-level hooks
can send events from **any project** to this monitor, including sessions
outside the task folder. File exclusions apply to sampled files and to extracted
tool paths. They do not filter words or paths in user prompts.

1. For Codex, choose **Connect Codex…** in the macOS menu. Install the
   Flowveil hooks if prompted. The panel can add Flowveil labels to an
   unchanged legacy installation after saving a backup alongside the file.
   For Claude Code, choose **Prompt timeline → Set up Claude Code…**.
   For custom settings, merge only the missing handlers into the event
   arrays in `~/.codex/hooks.json` or `~/.claude/settings.json`. Check your
   agent's active home directory first. Duplicate entries can run twice.
2. Choose **Open Codex in Terminal** or use **Settings → Hooks** in Codex.
   Expand an event to see its Flowveil label and check the command points to
   your installed `Flowveil.app/Contents/MacOS/flowveil-cli`. If every pending
   hook belongs to Flowveil, you can approve them together in the CLI using
   **Trust all and continue** or the **t** shortcut on the main `/hooks`
   screen. Otherwise review entries individually. In Claude Code, use
   `/hooks` to review the installation.
3. Return to the panel to recheck approval. Flowveil asks the local Codex
   CLI for hook status in your home directory when the panel opens or regains
   focus. It never grants trust. If verification is unavailable, inspect
   `/hooks` in the agent you use. A project or custom agent home may differ.
4. In **Prompt timeline**, choose **Metadata only** to retain tool names,
   times and local session numbers. **Include prompt previews** also stores
   up to 160 characters per prompt and selected file paths in the dashboard.
   Keyword and pattern checks can miss secrets or hide ordinary prompt text.
   File paths are visible in full and can reveal private information.
5. Submit a new prompt in a new session. Open **Prompt audit** and expand its
   row. Use **Replay** to inspect the original process chain and observation.

Changing mode, including choosing **Off**, clears the current timeline.
An open browser tab can retain its previous snapshot until refreshed.
Pausing the monitor skips hook events. A new monitor starts with capture
off. Stopped dashboards and earlier archives may retain previews. Remove
the Flowveil command entries from the agent settings before uninstalling
the app. Disabling capture leaves installed hooks in place.

For CLI use, configure command hooks for `UserPromptSubmit`, `PreToolUse`,
`PostToolUse` and `Stop`. Claude Code also supports `PostToolUseFailure`.
Use absolute paths and select `--agent codex` or `--agent claude`.

```sh
exec /absolute/path/flowveil monitor hook --agent codex --output /absolute/path/live
```

The helper consumes up to 1 MiB of hook JSON on stdin. It sends selected
fields over the monitor's local socket and emits no decision. Only preview
mode extracts the file target described below from tool inputs. Raw commands,
file contents, tool outputs and assistant replies are omitted. For an existing monitor,
select the mode with `flowveil monitor prompts metadata --output captures/menu`
or replace `metadata` with `preview` or `off`.

| Label | Evidence |
| --- | --- |
| Turn ID | The agent, session and Codex turn ID or Claude prompt ID match. A tool request alone does not prove execution. |
| Session estimate | The tool hook lacked a turn ID. One open turn in the same session was observed within 15 minutes. |
| Process tree estimate | The hook parent matches the sampled agent process instance. The observation appeared within ten seconds of a request, or while a call with a known ID was outstanding for up to 15 minutes. |
| Time only estimate | The hook parent was unavailable. A single recent candidate matched the executable name and timing. |

The last two labels are tentative. Only a sampled, matching process
instance qualifies for the longer window. A matching return or failure,
a turn ending, a process change or a sampling interruption closes that
window. Concurrent candidates, sampling gaps, unrecognized executable
names and short-lived operations can leave events unlinked. Hooks may be
missing or supplied by other local programs. In preview mode, explicit
read-only and network restrictions can raise [alerts](#alert-center).
Hooks cannot change trust settings. The timeline keeps up to 40 turns, 32 recent tools and 32 replay references per
turn. Older observations can expire from replay. Task reports and daily
summaries omit prompt text.

#### Short-lived file requests

**Prompt audit** compares file requests with sampled open
paths locally, without calling a model. Counts include requested, returned
and failed calls. The same path can appear in several requests.

- **Hook only** means the tool named a file and there was no matching sample.
  A fast open can fall between samples. A tool may also fail or never run.
- **Hook + OS sample** means a new open path matched the same monitored
  process tree and exactly one outstanding request for that path. This
  can distinguish concurrent sessions sharing a process. The path must
  match exactly before the return, failure or end hook arrives. The
  window is ten seconds, or up to 15 minutes with a tracked call ID.
  A matching descriptor cannot establish which operation opened the file
  or whether it read or wrote any bytes.

**Alerts → Sensitive paths · Hook only** lists returned requests for sensitive
targets without a matching sample. **View in timeline** jumps to that step.
These entries stay separate from unread counts, desktop notifications,
file observations and network correlation. They expire with the timeline.

The adapter accepts a literal `file_path` from `Read`, `Edit`, `MultiEdit`
and `Write`, or a single simple path in a Bash `cat`, `head` or `tail` command.
It skips compound commands, shell expansion and parent directory traversal.
Relative paths need an absolute working directory. Paths are compared by
spelling, without resolving symlinks. The monitor must have sampled the hook
parent as a selected agent. A matching startup exclusion for any executable
suppresses the tool path. Exact trust rules are checked for sampled processes
and the corresponding standard utilities. A missing path can also mean
the operation was unsupported, the agent had just started or the hook
was missing. These counts cannot measure overall capture coverage.

### Prompt audit

Open **Prompt audit** from the macOS menu or the dashboard. After
[connecting an agent](#prompt-timeline), choose **All prompts** to review
submitted turns, newest first. Expand a turn to follow the tool requests,
results and sampled activity in time order. **View evidence** jumps to
the step behind the summary.

- **With alerts** shows turns with linked alert evidence. Choose **Why
  linked** on a step to inspect the match. **View alert** opens the
  corresponding card when it is still current. If Alerts grouped a later
  occurrence into the same card, the earlier turn keeps its own observation
  and link explanation. Opening the audit does not mark alerts as read.
- **Possible deviations** uses local rules on English and Chinese previews.
  It flags an edit request during read-only work, a sampled non-loopback
  TCP peer when the prompt restricts network access, or a possible mismatch
  with the task folder or workspace. Even a failed edit request can appear.
  A connection alone cannot establish what was sent or why. Short previews,
  exceptions and unfamiliar wording can cause misses or false positives.
  These checks skip timing-only estimates and turns without a preview.
  The audit highlights never block tools or call a model. The monitor
  can also issue an alert for the stronger matches described below.
- **Unassigned** shows turns missing a prompt submission and current alerts
  with unassigned evidence. Open the alert to check any candidate prompts.
  Concurrent sessions and gaps in sampling can prevent a unique match.

The audit retains up to 64 linked alert observations per turn and 256
across the current timeline. Older observations can disappear from replay
while the audit still shows the original time, resource, process chain
and link explanation. Metadata mode omits prompt text, but sampled paths
and network peers can still appear. Changing capture mode clears the
current timeline. The monitor cannot reconstruct earlier prompts.

#### Prompt link health

The ratio counts retained alerts in this run whose latest evidence links
to a submitted turn. Exact hook requests appear separately from process
and timing estimates. Low-risk observations are excluded. Both the file and connection need a link for a paired
alert. If either link relies on timing alone, the whole alert counts as a
timing estimate. A process match still cannot prove intent. CPU, memory
and rapid workspace changes span multiple samples and appear separately.
Earlier runs are excluded. When capture is off or there are no eligible
alerts, the dashboard omits the ratio.

Choose **Inspect gaps** to see missing submissions, baseline observations,
ambiguous matches and evidence older than the retained turns. A link can
exist without a visible preview. The agent rows count submissions and tool
requests still present in the timeline. An empty row can simply mean the
agent has been idle. If you expected activity, check Flowveil in the agent’s
`/hooks` settings and submit a new prompt.

### Task relevance

Open **Alerts → Unread** and read the newest finding on the card.
The prompt appears first when a preview is available. Three lines
explain what Flowveil knows.

- **Why linked** identifies the tool request and the time between that
  request and the observation. A turn ID connects a request to a prompt.
  An exact path, process instance or timing can connect the request to
  the observation with different levels of confidence. **Why candidates**
  explains why more than one turn might fit or why a gap prevents
  attribution.
- **Observed** describes what the system sampled, when it happened and
  which process was involved. Seeing an open file cannot prove a read.
- **Why flagged** explains the rule, history comparison or threshold
  that raised the alert. An alert can fire without any prompt hooks.

**View evidence** jumps to the exact step in the prompt timeline. If
the step has left the timeline, **View turn** opens the retained turn.
Individual observations show matched prompts above their evidence.
**Activity → Replay → View evidence** also offers a prompt lookup.

When an alert is created, Flowveil matches each eligible observation by
timestamp, process chain and resource. It keeps the alert and observation
IDs with the turn, together with the qualifying tool name, request time
and match type. This preserves the original reason after later tool
calls arrive, without copying the prompt. The link survives the
32-step display limit and replay eviction while both the alert and the
turn remain. New grouped evidence replaces the previous link. Only the
latest sample has a timestamp. File and connection observations in a
linked alert are matched separately. Process and time links are estimates.

If no unique link is available, **Same-process candidate prompt** shows
turns that were open at observation time on the same sampled agent
instance. Flowveil checks the PID, executable, parent and start time.
A prompt or tool request must have arrived in the preceding 15 minutes.
These candidates are saved at sampling time, including when the monitor
resumes and finds a file already open. **Trigger unconfirmed** means
the prompt is shown for comparison only. Each candidate opens its own
timeline entry. Flowveil does not assess task relevance from a candidate alone.

If monitoring starts in the middle of a turn, the first tool request
with both session and turn IDs can start a partial timeline entry.
Flowveil shows the available calls and results and explains that the
original prompt submission was missing. The menu counts only received
prompt submissions. Flowveil does not read chat histories to fill gaps.

When a preview is missing, check the explanation at the top of the card.
Prompt capture may be off, set to metadata only, or withholding private
text. Earlier chats cannot be recovered. Sampling gaps, concurrent turns,
a missing tool hook or an expired observation can prevent a unique match.
CPU, memory and workspace change totals can span multiple requests.
Flowveil never substitutes the most recent prompt for missing evidence.

In **Prompt audit**, each collapsed turn highlights one
retained step. Choose **View evidence** to jump to that exact step, or
expand the turn and choose **Review only** to see all flagged steps.
The highlight prioritizes a new non-loopback TCP peer on the same process
within 30 seconds of an open sensitive file, then possible conflicts with
explicit read-only or network restrictions, then sensitive paths and
possible scope mismatches. A time-only link is labeled as an estimate.
A file named in the prompt can still trigger a sensitive path warning.

The highlight shows tool requests, outcomes and observed activity separately.
A tool returning cannot establish a successful read or write. An open file
followed by a connection cannot establish a transfer. Missing or expired
evidence leaves gaps. Highlights use the existing timeline without changing
alerts, read status or notifications.

The dashboard compares the retained preview with filenames, the task folder
or workspace, tool names and process observations. It recognizes common
English and Chinese task words. Without a preview or with timing alone,
task relevance stays unknown and sensitive observations remain visible.
These local rules use no model calls, grant no permissions and never block actions.

### Task scope

Choose **Start task…** in the macOS menu before the work begins. Select the
folder that defines the task. Only one task can run per monitor. The same
controls work from the CLI against an existing monitor.

```sh
flowveil monitor task-start --output captures/menu --workspace "$PWD"
flowveil monitor status --output captures/menu --json
flowveil monitor task-end --output captures/menu
```

The first complete sample establishes the starting point. Flowveil compares
later consecutive samples across all configured agents and their descendants.
Files already open at the start are excluded until they disappear and reappear.
The selected folder only classifies observations. It does not change collection,
permissions, the allowlist, sensitive path rules or workspace auditing.

| Group | How to read it |
| --- | --- |
| Sensitive paths | A built-in filename hint or configured sensitive path takes precedence in every folder. |
| Outside the folder | The path falls outside the task folder, even if it is familiar or belongs to another monitored workspace. |
| Known cache locations | Common macOS and package cache paths outside the folder are shown separately. A match does not grant trust. |
| Inside the folder | The path lies under the chosen directory and has no sensitive hint. |

The review count adds sensitive and outside observations. A later non-loopback
TCP peer on the same process within 30 seconds appears as additional evidence
without increasing this count. Up to 64 recent sensitive observations can
await a match. Each group keeps totals and the latest 24 examples. A pause,
failed sample or interruption breaks the comparison. Brief opens can be missed.
The monitor cannot establish reads, transfers or which prompt caused activity.

**End task and view report** saves `task-<started>.html` in the private output
directory. The CLI prints the filename. Automation can pass `--started` with
the value of `task.started` from the JSON status to avoid ending a different
task. The status includes counts and omits paths. Pausing keeps the task open.
Stopping the monitor also attempts to save the current task. Reports contain
local paths and may include network addresses. They remain in the output
directory or its archive until you remove them.

### Dashboard views

The macOS background monitor keeps eight views in one local HTML file.
The selected view persists across refreshes. Reports use Simplified Chinese
when the browser’s first preferred language is Chinese and English otherwise.
A browser language change preserves the current view and filters. PID-only
snapshots keep their chart navigation.

| View | What to inspect |
| --- | --- |
| Overview | Task scope, current-day task highlights, sensitive matches and running applications |
| Prompt audit | Per-prompt tool requests, linked alert evidence, possible deviations and unassigned activity |
| Sessions | Estimated task timelines, related alerts and recurring launch chains |
| Activity | Replay, trends, program filters, process chains and snapshot evidence |
| Files | Workspace changes when enabled, open paths by type and recent files |
| Network | Local listener matches and TCP peers by port |
| Resources | Per-application CPU, resident memory, disk read and write rates |
| Alerts | Grouped alerts, notification settings, repeated activity and the behavior baseline |
| Settings | Target status, monitor health, workspace scope and allowlist controls |

Target paths, file patterns and workspace roots are set at startup. Managing
exact trust rules requires a configured trust store.

### Estimated sessions

Open **Sessions** or choose **View session** from a task or a linked alert.
A session covers the retained observations on one continuously sampled
branch under a monitored process. The first child identifies the branch.
Parallel branches stay separate. A changed process instance, a sampling
gap, more than 60 seconds without activity or a ten-minute limit starts
a new session. Root-only and truncated chains stay in a single 30-second
replay chapter. Older snapshots can fall back to replay chapters.

The time span runs from the first to the last retained observation. A
single sample gives no duration. The last 512 events can cover several
prompts or only part of one. Use the application and activity filters
to find a session. Expand a row to inspect its timeline, then replay
the observation behind its summary. Reset the view to resume refresh.

A workspace change appears alongside a session only when its timestamp
falls in that span and an open path and PID chain match. Other programs
could have made the change. File and TCP alerts are linked by their latest
evidence. Repeated launches link to the session where the threshold was
reached. Workspace and resource totals appear under **Alerts → Runtime health**.

**Recurring launch chains** ranks identical executable paths seen across
at least two retained sessions by session count and then launch count.
This summary is computed locally. Frequent activity still needs review
until you explicitly save a rule.

### Alert center

**Overview → Open alerts** shows pending groups for this monitor run.
**Alerts** puts high-priority groups first. Expand the rules for notification
status. Each card shows the latest evidence, why it was flagged and where
to check next. All evaluation happens locally in the monitor without a
model or an open browser. Alerts cannot establish intent or block actions.

The risk label describes urgency. The evidence label tells you what was
observed. **High** groups can trigger a generic notification when enabled.
**Medium** groups enter the unread list. **Low-risk activity** and
**Runtime health** have separate filters and never add to the unread count.
Expected launches remain under **Expected**. Flowveil reserves **Critical**
for confirmed severe impact. The current observations cannot establish
that level of impact automatically.

| Signal | Rule | Priority |
| --- | --- | --- |
| Edit requested during read-only work | A monitored agent requested `Edit`, `MultiEdit`, `Write` or `apply_patch` with the same turn ID as a read-only instruction. | High |
| Network restriction | The monitor saw a new non-loopback TCP peer in a process tree linked to a prompt restricting network use. Familiar addresses also qualify. Timing alone cannot escalate the signal. | High |
| Sensitive path followed by TCP | The first later TCP observation for the same process within 30 seconds includes a non-loopback peer. Only the last 64 sensitive traces with continuous sampling qualify. | High |
| Sensitive path | An open path matches credentials, keys, a configured sensitive rule or another protected filename. | High |
| Project environment file | Inside a configured workspace, `.env`, `.env.local`, `.env.development` and `.env.test` receive lower priority unless explicitly protected or outside an active task folder. Other sensitive names, including `.env.production`, stay high. | Medium |
| Unfamiliar TCP endpoint | The non-loopback address and port are new to the app’s baseline. A local proxy can hide the destination. | Medium |
| Outside path | A new open path outside all monitored workspaces. Routine temporary and cache paths are skipped. | Low, rising to medium outside an explicitly selected task folder |
| Repeated launches | The same parent chain launches an executable at least six times across three samples in ten minutes. Gaps over 45 seconds reset the count. | Low, rising to medium at 24 launches across at least six samples |
| Workspace changes | At least 20 changes in 30 seconds with `--audit-workspace`. The count can include changes by other apps. | Runtime health |
| CPU or resident memory | At least 60 seconds of complete readings at or above the per-application threshold. | Runtime health |

The first two rules require **Include prompt previews**. They recognize
simple, explicit English and Chinese instructions in a complete preview.
Withheld, truncated or ambiguous instructions may leave gaps. A request
can fail, and a returned tool does not prove a file changed. An agent
connection could be its own model traffic. A time sequence cannot establish
a data transfer. Check the original evidence before acting.

The monitor keeps the rule category, tool name and any reported outcome
on an edit alert. The prompt and requested path stay in the opt-in timeline.
Clearing the timeline removes those links. Sensitive path deduplication
accounts for the active task and a matched prompt turn when available.
Without either, it applies per app and path for this run. The monitor
remembers up to 4,096 such fingerprints.

The first complete observation seeds a new executable’s baseline. Subsequent
comparisons look back up to 30 days when a persistent baseline is available.
Sensitive matches are checked immediately. Startup file exclusions still apply.
Workspace and usage windows restart after gaps. CPU uses three times the
earlier median, bounded to 100–200% of a logical core. Resident memory uses
twice the earlier median, bounded to 1–4 GiB. Both use earlier continuous
readings from the retained resource history, excluding the minute under
test. With fewer than 30 earlier readings the upper bounds apply.

Up to 100 current records remain in the report. At capacity, quiet or
acknowledged records expire before unread high-priority groups. Similar
signals with the same app, rule and scope can group for ten minutes.
Each read-only edit request keeps its own card. Repeated launches
use their own process families. Repeat alerts that reach their thresholds
in the same estimated session share a card within each filter. The session
timeline retains individual alert records. A new observation reopens a reviewed group.
Review marks and muted app categories use tab storage. High-priority groups
cannot be muted individually. The observation list below has separate
counts and review marks. Neither list changes the underlying baseline.

#### Unread alerts

A badge on **Alerts**, the browser tab title and a banner on other pages
show unread groups. Select **View alerts** to open the unread filter. Opening
the page leaves alerts unread. Choose **Mark read** on one card or **Mark all
read** to acknowledge the unread list. Current cards remain open until
reviewed. Reviewing or muting also acknowledges the affected alerts. New
evidence creates a new unread entry even when the monitor combines it with
a previous finding. Expected alerts do not count toward the badge.

The menu uses `--archive-previous`. On restart, a managed monitor carries
up to 256 unread groups from earlier runs, separately from the 100 current
groups. **Earlier runs** lists these cards, including any you have read
since starting the current run. The next restart drops acknowledged groups.
The first upgrade from a version without this feature also checks the most
recent already archived run. There is no general import of older history.

Open **Original report** to inspect the original evidence and any prompt
available when the alert fired. Older reports open the unread list so you
can find the card by time. The new dashboard stores only a reference to
the local archive and a short summary with the app name, category, time,
priority and read status. The original report must remain in its private
sibling directory. Removing an archive removes access to its evidence.
Restored alerts do not trigger notifications or affect the new baseline.

Mark earlier alerts read in the **live dashboard**. With `--trust-store`,
read marks sync with the menu and survive managed restarts. An archived
report is a snapshot. Marks there or on dashboards without the local
control channel stay in the current browser tab. Use the menu or the CLI
to acknowledge all groups persistently in that case. Muted categories and
reviews remain local to each tab.

```sh
flowveil monitor status --output captures/monitor --json
flowveil monitor mark-all-read --output captures/monitor
```

The JSON fields `unread` and `unread_high` include earlier groups.
`unread_archived` is the earlier-run subset. `archive_incomplete` indicates
a missing or invalid source or a retention limit during restoration.
`high_recent` covers the last ten minutes of the current run only.

#### Alert feedback

Use `--trust-store FILE` when starting the monitor or installing the menu
app to enable feedback. Open **Alerts** on the live dashboard. On a current
medium- or high-risk alert, expand
**Did this fit your task?** and choose **Expected for this task** or
**Confirmed abnormal**. Both mark that finding as read. It stays open
until you review it. When a card contains several launch groups, judge
each group separately. New evidence starts with no decision.

Choose **Correct link** or **Wrong link** beside a visible, uniquely
linked prompt. These choices leave the alert's read status and risk
unchanged. A wrong link stays flagged beside the original evidence.
File and connection prompts can be rated separately. Candidates, hidden
prompts and replay-only matches have no feedback controls.

You can change or undo a decision while the finding or link remains
available. Undo keeps read marks. Only an explicit confirmation of
[Always expected](#expected-launch-rules) creates a persistent launch
rule. No feedback changes file exclusions or lowers the risk of sensitive
activity.

The top of **Alerts** shows the count behind each percentage. A dash
means no one has rated that kind of evidence yet.

| Metric | Numerator | Denominator |
| --- | --- | --- |
| False alert rate | Expected for this task | Alerts with a decision |
| Confirmed alert rate | Confirmed abnormal | Alerts with a decision |
| Prompt link accuracy | Correct links | Links rated correct or wrong |

These figures describe the local sample you rated. Read marks, reviews,
muting and saved rules do not count as votes. Each correction replaces
the previous choice. The private report holds only IDs, choices and
counts for feedback. The collector sends no prompts to a model. When
evidence leaves the active list, its feedback still counts toward totals.
Managed restarts with `--archive-previous` restore only the totals from
the last report. Earlier reports are read-only for feedback.

#### macOS notifications

Desktop notifications default to off. Start with `--notify` or change the
running monitor without restarting it. A test requests one generic banner
without changing the setting.

```sh
flowveil monitor notifications --output captures/monitor on
flowveil monitor notifications --output captures/monitor test
flowveil monitor notifications --output captures/monitor off
```

With `--trust-store`, the live **Alerts** page also provides an on/off
switch through the same private loopback control channel. Changes last
for this monitor run. Only new high-priority groups request notifications.
Automatic requests are combined per sample and limited to one every five
minutes. Suppressed requests stay visible as alerts and are never queued
for later delivery. The monitor sends a fixed message through macOS
`osascript` with no paths, addresses or process names. The submitted count
tracks successful script completions including tests. System notification
settings and Focus can affect banner display. Collection continues if
delivery fails.

### Resource usage

Select a metric in **Resources** and choose an application from the menu or
table. Select its row again to return to the aggregate. The chart retains
the latest 180 complete samples for up to 32 applications per sample. The
table shows the latest complete sample and indicates how many processes had
comparable counters. Historical snapshots without counters show no estimates.

The monitor reads macOS process usage counters for each observed PID. Each
process belongs to its nearest monitored ancestor. CPU time combines user
and system time. A logical core at full utilization is 100%, so an
application using more than one core can exceed 100%. Resident memory
sums RSS and can count shared pages more than once. Disk rates use the
kernel's physical I/O counters in bytes per second. They cannot establish
which file was read or written.

Rates require two consecutive readings for the same process instance and
monitored application. A gap, process restart or counter reset breaks the
comparison. A dash indicates no usable reading. If only some processes
have readings, the displayed totals cover just those processes. Short-lived
work between samples can be missed. These figures cover the process tree
and cannot be assigned to an individual prompt.

### TCP connections

The macOS background monitor groups established TCP peers in the last
snapshot and shows recent observations from replay separately. For observed
loopback ports, it checks same-user listening sockets locally with `lsof`.
The check sends no packets and performs no DNS lookups. It records a
matching process name, PID and wildcard binding when applicable. Replay
keeps the match from the observation time. A listener may change between
samples. The monitor leaves matches unresolved on ambiguity, failed
lookups, more than 64 ports or more than 256 KiB of listener output.

Known proxy names provide a hint only. A listener match cannot establish
which side initiated the connection, whether a proxy relayed traffic,
the ultimate destination or which data crossed the connection.

### Workspace changes

Add `--audit-workspace` to `monitor start` with one or more `--workspace DIR`
arguments. This optional comparison covers all regular files in the selected
trees while at least one target is running. It can include changes made by
other programs and by the user. Choose a project directory carefully.

The first complete scan sets a baseline. A new or missing regular file path
counts as added or removed. A change in size, modification time or file
identity counts as changed. A rename can appear as a removal and an
addition. Edits between samples can be missed. The monitor never opens the
files to read their contents. Expand a row for the before and after metadata.
**Observed open** shows up to four monitored process chains with the same
path open in either adjacent sample. This cannot identify the writer.

The monitor skips symlinks, its output directory, configured data stores
and directories named `.git`, `.hg`, `.svn`, `node_modules`, `target`, `dist`,
`captures`, `.cache`, `.venv`, `__pycache__` or `.next`. All path patterns from
`--allowlist` apply, including agent-specific patterns, since the author
is unknown. Dashboard trust rules apply to executable-specific open file
observations. Use `--allowlist` to exclude paths from the workspace scan.

A scan has a budget of 10,000 directory entries, 48 levels, 4 MiB of path
data, 4,096 bytes per path and roughly 400 ms. An unreadable tree, a
non-UTF-8 name or an exceeded budget skips the comparison. Choose a smaller
root if limits persist. After a gap, pause, failed scan or idle period, the
monitor starts with a new baseline. Counts cover the current run. Only the
latest 100 records are included in the local dashboard. Keep the HTML
private as it can contain absolute paths, timestamps and process names.

### Task summary

Open **Task summary** in **Overview**. **Highlights** keeps the latest
group per application label and activity type from the current monitoring
day, plus sensitive matches. The latest observation stays visible even
when its purpose is unknown. A new day starts a separate summary group.
Use **All activity** for every retained group or **Sensitive paths** for
matches only. Select an application to narrow the list.

Expand a row to see the basis for its explanation. The summary counts
distinct file paths and TCP endpoints. The evidence lists show individual
observations, so the same path or endpoint may appear more than once.
**Replay this observation** opens the replay group containing the evidence
behind the title. Close replay and select **Reset view** to resume dashboard
refresh. Sampling continues while you inspect evidence.

A group follows one monitored process and one direct child branch. It can
span several 30-second replay groups for up to ten minutes. More than
60 seconds without a new observation on the branch, an interruption or a
change in sampled process identity starts a new group. Root-only observations
and truncated chains stay within a single replay group. Older snapshots
without task identifiers use replay groups. The dashboard analyzes the latest
512 retained events, so the beginning of a group can be missing.

Local rules recognize script runtimes, shells, file and archive tools, web
clients, remote access and sync tools, package managers, compilers and
test runners from observed process names. A browser test requires
a headless browser below a recognized test runner in the same chain.
Sensitive path matches take precedence. The summary cannot establish a
prompt boundary, task outcome, file read or data transfer. No model call,
prompt capture or new network connection is required.

### Repeated activity

Open **Repeated activity** in the macOS monitor to review repeated child
processes in the latest 512 replay observations. The dashboard looks for
at least six newly visible children with the same executable and parent
chain across at least three sample times. A group spans at most ten minutes
and a gap of more than 45 seconds between observations starts a new group.
A single burst of parallel children cannot trigger a card on its own.

The monitor fingerprints the child executable path and the executable paths,
PIDs and sampled start times of its ancestors up to the monitored target.
A sampling interruption or a change in the sampled parent identity breaks
the group. Truncated chains are skipped. Older snapshots without these
fingerprints can only give an estimate based on names and PIDs.

**View evidence** shows each retained child observation. File and peer
entries must match that process chain and sample time. Later activity and
short-lived processes may be missing. A TCP observation cannot tell you
how many requests ran, what they returned or whether a program retried.

**Expected once** sets aside the current group until another child appears.
**Mute this pattern** also covers later groups with that fingerprint. Open
**Expected or muted** to undo either action. A sensitive path observed
alongside a child keeps that group visible. The tab stores observation IDs
and up to 128 muted fingerprints for this monitor run. Neither action
changes collection, the review queue, replay or the allowlist.

### Expected launch rules

With `--trust-store FILE`, choose **Always expected** on an eligible repeat
alert and confirm the scope. The rule moves matching ordinary repeats to
**Expected** and leaves sampling, file exclusions and high-priority alerts
unchanged. A retained sensitive path in the triggering session keeps the
corresponding repeat alert out of this rule. Revoke rules in **Settings →
Expected launch rules** or directly on an expected alert.

The fingerprint covers the ordered executable paths from monitored root
to child. It ignores PIDs, arguments and start times, so the same tools
can match in different projects when they share a store. A changed path
starts a new pattern. For an abbreviated process name the monitor checks
the macOS executable path on both sides of descriptor collection. Missing,
ambiguous or truncated chains cannot create persistent rules.

The owner-only trust store keeps up to 128 launch fingerprints and save
times separately from exact file rules. It contains no raw launch paths.
Reuse that store across restarts. Older stores load with no launch rules.
Older versions may reject a store containing launch rules. If an executable
chain is no longer in the report, Settings identifies its rule by the
fingerprint prefix and save time.

### Activity replay

Expand **Activity replay** near the top of the monitor dashboard to inspect
a fixed snapshot. The list starts with the newest group. Play steps forward
every three seconds and restarts from the oldest visible group at the end.
Use the arrows to step manually or choose an application, sensitive paths,
TCP peers or previously marked groups. Close replay to allow automatic
refresh again. Sampling continues in the background.

The monitor keeps the last 512 replay observations of the current run
in memory and in the latest dashboard. This window is separate from the
100 new baseline discoveries. A familiar process or file can appear again
after leaving a snapshot. At startup and after interruptions, only sensitive
matches are recorded from the initial snapshot, with an explicit label.
Short actions between snapshots can go unseen.

A group covers up to 30 seconds from its first observation under one
monitored process and one direct child branch. Events on the root itself
form a separate group. A changed process identity or sampling gap breaks the
window. A truncated chain is grouped conservatively by the observed PID.
Simultaneous observations have no known order. A shared branch can serve
multiple conversations. The grouping cannot identify a prompt.

Local rules use tool names in the process chain, path categories and TCP
peers to suggest an activity. Sensitive path hints take priority. Confidence
describes the evidence for that category. The rules cannot establish user
intent, command arguments, file reads, transfers or task success. Use
**View evidence** to see the underlying observations.

**Mark expected** records an observation ID for this browser tab. New
observations added to the group require a fresh decision. This has no
effect on the review queue, alerts, trust rules or future collection.
The aggregate daily file cannot reconstruct a replay.

### Daily activity report

Choose **Daily report** on the dashboard or open `DIRECTORY/daily.html`.
The monitor generates a self-contained report at startup, roughly once
per minute during sampling, and on pause and stop. Reload an open report
to see the latest snapshot. It defaults to yesterday when available,
otherwise today. The date selector covers up to seven local calendar dates.
Use **Print / PDF** for the selected date. Keep the HTML private because
it embeds every retained date.

The report counts discoveries against each executable’s baseline before
the dashboard drops old review rows. Child programs, outside paths and TCP
peers count individually, even when the dashboard groups them together.
Outside paths require `--workspace`. The temporary and cache count uses
path prefixes. Non-loopback addresses can be on a private network.
Sensitive path matches count observations independently of new discoveries.
A later TCP peer on the same process within 30 seconds merits review.
The timing cannot establish a transfer.

Select an hourly bar or use the hour menu for a breakdown. Hours use the
collector’s local clock. Repeated hours share a bucket. Application rows
combine identical display names and group additional names beyond 32 under
**Other applications**. The observation window spans the first through
last recorded samples or failures. Failed and partial samples are reported
separately from resumes after sleep. A complete sample with an application
waiting for launch or no longer running counts as idle. If a release or
executable problem is also present, the sample counts under target issues
instead. Earlier unmatched samples remain separate because their cause
cannot be recovered. These counts represent samples, not distinct apps.
Older reconstructed totals can lack attribution. The report
separates them from hourly and application counts and labels lower bounds.

Without `--daily-store`, summaries cover only the current run. Supply a
private JSON file to persist the latest seven dates over restarts. Reuse
the same file with one monitor and a consistent monitoring scope. Give
the baseline, trust store and daily store separate filenames. A new
monitor still needs a fresh output directory. Checkpointing is atomic.
A crash can lose observations since the last checkpoint. A save failure
appears in the report without stopping collection. The baseline database
alone cannot recreate earlier reports.

### Review priorities and trust controls

Priority buttons count unreviewed groups in the retained evidence. Daily
summary counts and the current open-file list have different time ranges.
Priorities help decide what to inspect. They cannot determine intent.

| Priority | Why it appears |
| --- | --- |
| High priority | A sensitive path match was followed by a newly visible TCP peer on the same process within 30 seconds. Loopback peers stay in Needs attention. |
| Needs attention | A sensitive file was observed, including at startup, without the higher-priority signal. |
| Unusual | A new child program, TCP peer or other outside path was discovered against the agent's baseline. |
| Routine | An outside path matched a temporary or cache location. Sensitive path hints take precedence. |

Temporary locations include `/tmp`, `/var/tmp`, `/var/folders` and their
`/private` equivalents. Cache locations include system and user
`Library/Caches` directories. **Routine** groups paths from the same
directory, monitored application, executable and parent chain within
five minutes of the newest entry in the group. For the monitored root
itself, grouping is limited to one process instance. Expand a group to
see each timestamp, process chain and path. A review mark applies only to
the displayed members. Sensitive path matches stay in the main queue.
New loopback TCP peers from the same agent, program and loopback address
within five seconds share a review row. Separate ports and PIDs remain
visible alongside the time and process chain for each entry. Expand the row
before marking it reviewed. Non-loopback peers and sensitive path traces
retain separate rows. The discovery count still counts individual records.
No observations are discarded by priority or grouping.

Add `--trust-store FILE` at startup to enable **Trust exact file** in the
local dashboard. Pick a new private file or reuse the same trust store
on a later run. Use one writer per store. Only observed outside paths from
complete snapshots that have an unambiguous absolute executable and path
can be trusted. This control skips built-in and configured sensitive matches.
The startup allowlist is applied first and can still exclude sensitive files.

One click excludes that exact executable and file path on subsequent scans,
even when other agents launch that executable. Existing evidence remains.
**Allowlist** shows the fingerprint and creation time for each saved pair.
Choose **Undo trust** to resume future observation. The stored baseline may
already recognize that path. This action does not remove startup rules.
The owner-only file stores up to 512 SHA-256 fingerprints and timestamps.
A guessed path pair can be checked against its fingerprint.

Trust controls use a write-only HTTP listener on a random IPv4 loopback port.
Only the active page needs its per-run token. Keep that file private.
A browser may require local network access to submit a change. If a change
cannot be confirmed, reload and inspect **Allowlist**. No monitoring data is
served over HTTP. Omit `--trust-store` to disable the listener and its rules.

### Monitor health

Open **Settings → Monitor health** for complete, partial and failed snapshot counts
since startup, plus the latest 20 closed gaps and any current interruption.
Continuity is the share of measured time between consecutive complete samples
no more than seven seconds apart. The whole interval from the previous
complete observation through recovery is unverified after a pause, failure,
partial sample or excessive delay. A gap lists the first observed reason.
The headline rate divides continuous time by measured time awake. The
expanded panel also includes overall continuity, which counts sleep in
elapsed time. Flowveil estimates sleep from the difference between elapsed
intervals on the macOS monotonic raw and uptime raw clocks. It subtracts
only sleep of at least one second when the elapsed clock agrees with wall
time to within a second. Clock failures and unexplained delays receive no
sleep credit. A pause or failure can overlap sleep. Its remaining awake
duration stays unverified. Neither rate measures actions between samples
or whether every target matched.

### Activity summary and process chains

**Applications** groups the latest complete snapshot by monitored executable.
Expand an application to see its role when known, its process name and its
root PIDs. **View files and connections** filters the evidence to that target
and its helpers. A nested monitored target has a separate row.

Flowveil infers familiar Copilot and Codex labels from installation paths.
Other programs keep their executable names. The labels do not verify code
signatures or affect trust rules. File categories come from visible paths
after exclusions. A snapshot with no TCP peers cannot establish that an
application is idle.

The monitor builds the summary locally with deterministic rules.
It starts at the first snapshot in this run or the first snapshot of a new
local calendar day. Counts reset at that boundary. The summary shows sample
coverage and counts new discoveries against the per-agent baseline. A pause,
error, incomplete sample or long interval can leave gaps. An older dashboard
keeps its original dates. The baseline file cannot reconstruct a previous day.

**Process chains** shows parent and child names with PIDs from the latest
snapshot. Each discovery also retains its chain at observation time, up to
12 processes from the observed process back to the nearest selected ancestor.
An ellipsis indicates truncation. The observed parent chain cannot identify a
prompt or explain the user's intent.

**Sensitive paths** uses the same file exclusions as the rest of the dashboard.
Built-in filename hints cover common SSH key names under `.ssh`, AWS credentials,
Google Cloud application default credentials, Kubernetes config, `.netrc`,
`.git-credentials`, `.npmrc`, `.pypirc`, `.key`, `.p12`, `.pfx` and `.env`
variants. Environment filenames ending in `.example`, `.sample`, `.template` or
`.dist` are skipped. A match can be a harmless file, and a different filename
can hide a secret. File contents are never inspected.

Add `--sensitive-path PATH` to `monitor start` for each additional absolute
file or directory. Use the spelling macOS reports. Matching is lexical by
path component, without resolving aliases. The dashboard shows observed paths
and the reason for a match. The configured path list stays out of the report.

**Sensitive open now** lists current matches, even in a partial snapshot.
Daily observations count one appearance per process and path in complete
samples, including files visible at startup or after a gap. A continuously
visible file counts once. Only the latest 64 observations are retained for
inspection and correlation. Daily counts can exceed the retained rows.

**File → TCP** shows the first subsequent snapshot within 30 seconds with a
newly visible established TCP peer on the same process. Process matching
uses PID, reported start time, executable and parent PID across consecutive
complete snapshots. Gaps and process changes break the chain. Same-snapshot
observations have no inferred order. If several peers appear together, one
is shown. Several file observations can share that peer. The order describes
when resources were visible to the sampler. It cannot establish a read,
connection direction, data transfer or causation.

Opening a detail panel pauses page refresh while sampling continues. Close
the panel to resume updates. Treat the HTML as private, including after stop.

### Review and retention

Use `--workspace DIR` to identify open files outside the selected directories.
Repeat the flag for multiple roots. Flowveil resolves the roots at startup
and compares complete path components against the paths reported by macOS.
This is a path comparison. Aliases and mounts can affect the result.
Without a workspace, only program and peer discoveries are tracked.
File exclusions run before workspace checks and baseline updates.

- **Outside workspace** lists all visible open paths outside these roots in the
  latest snapshot, once per process and path. Other projects, libraries and
  caches may appear here.
- **Needs review** includes sensitive observations and prioritizes new child executable paths, established TCP peers
  (IP and port), and outside file paths per agent. The first complete observation
  for an agent without history seeds its known resources. A resource seen in
  the last 30 UTC calendar days, including today, is counted once even if
  several processes use it. A new address can belong to a familiar service.
- **Reviewed** holds marks for this browser tab and monitor run. Undo a mark
  to return an item to the queue. If the browser blocks tab storage, marks
  reset on reload. The page retains the latest 100 discoveries from this run
  including reviewed items. Marking an item leaves future collection unchanged.
- **Behavior baseline** groups all instances by resolved executable path.
  The number after an agent name identifies a resolved target in this run.
  Newly followed versions receive new numbers without renumbering existing targets. A helper belongs to the nearest selected ancestor.
  Averages use the first complete active snapshot per UTC minute over the
  selected 7 or 30 calendar days, including today. Counts cover processes,
  process/path pairs and process/peer pairs. Coverage shows observed days and
  sampled minutes. Incomplete snapshots do not update history.

By default, comparisons use memory and end when the monitor stops. Pass
`--baseline FILE` to create or reuse a private SQLite file under an existing
directory. Keep it separate from event databases. The store contains counts
and SHA-256 digests of agent and resource identifiers. It has a 128 MiB limit
and prunes expired rows on complete observations. Start with a separate file
if you change workspace or exclusion settings and want a fresh comparison.
Stop the monitor before removing the file. The dashboard itself contains
readable workspace paths and recent discoveries and remains on disk.

## Watch a running process on macOS

```bash
flowveil watch --pid 12345 --output activity --duration 300 --allowlist samples/agent-allowlist.json
```

Choose a PID visible to the current user. This works with any executable.
For an agent running through a shared interpreter, select its specific process.
Multiple conversations may share a process. No chat history, command line,
file contents or network payload is collected. Paths and peers may be private.

Open the new directory's `index.html` locally. Every two seconds or so, Flowveil
runs macOS `ps` and `lsof` and atomically refreshes this owner-only page. The
duration defaults to 300 seconds and accepts 1–3600. Stopping the watcher
leaves the selected process running. An interrupted run retains its last page.
The browser pauses refresh while inspecting details. Use the legend to toggle
series and the arrow keys on the chart to inspect samples.

Counts reflect the visible processes and distinct open file paths and established
TCP peers per process at each sample. Two sockets to the same peer in the same
process count once. The page retains the latest snapshot, up to 12 newly visible
files and a series of counts. Short-lived processes, closed descriptors and
changes between samples may be missed. Process identity checks use PID, parent,
executable and start time at second precision. Snapshots cannot confirm reads,
transfers or intent. They do not feed the network correlation rules.

## Explore the dashboard

Both macOS modes embed Apache ECharts and their data in one HTML file. Opening
a dashboard requires no server, JavaScript installation, or internet access.

- **Activity over time** shows all monitored programs. Select the last minute,
  five minutes, or all retained points. Use the legend to hide a series. Hover
  or use the arrow keys, Home, and End to inspect individual samples.
- **Appeared** and **Disappeared** compare consecutive snapshots. Replacing
  one file with another changes both counts even if the open-file total stays
  flat. Entries are distinct per process. The first sample, incomplete pairs,
  pauses, failed samples, and gaps longer than seven seconds have no comparison.
  These counts describe visibility, so a disappearance does not prove a close.
- **Top programs** groups the latest snapshot by executable name. Rank up to
  seven programs by process count, open files, or established TCP peers. Click
  a bar or choose a program or PID in **Snapshot breakdown**. Names can be
  shared by unrelated executables.
- **Open files by type** groups names by suffix. **TCP peers by port** groups
  remote endpoints by port. Select a slice or its legend entry to inspect the
  matching evidence. Use **Reset** to clear snapshot filters. The history and
  recent file appearances always cover the whole monitored scope.
- **Freeze view** holds the browser page without stopping the monitor.
  **Resume live** reloads the latest snapshot. To suspend collection itself,
  use `flowveil monitor pause`.

The retained samples contain totals and change counts. The dashboard keeps
the current file and peer lists and a small recent-file list. Selecting a
historical point cannot reconstruct the full file or peer list at that time.

## File exclusions before recording

`monitor start`, `watch`, `record` and `normalize` accept an optional `--allowlist FILE`. With
no file specified nothing is excluded. See the [example configuration](../samples/agent-allowlist.json).

```json
{
  "files": ["/tmp/example-agent.log"],
  "agents": [
    {"executable": "/opt/example/bin/assistant", "paths": ["~/.example/logs/*.log"]}
  ]
}
```

`files` matches exact absolute paths across all programs. Agent rules require
both the executable and a matching path. Use an absolute executable path for a
narrow match, or a basename to match every executable with that name. Rules
do not automatically extend to helpers. A name alone cannot authenticate an
executable. Each path component accepts at most one `*`, which cannot cross
a slash. Matching is case-sensitive. `~/` uses the current user's HOME, including
for offline imports. Prefer absolute paths when importing from a different host.
Symlink aliases are not resolved. The JSON file is limited to 64 KiB.

Filtering happens in memory before saving file observations. Matching records
are unavailable for later investigation. Network and lifecycle observations
are unaffected. Existing files and raw eslogger inputs are untouched. Linux
reports the excluded count in the capture summary without saving rule paths.
Normalization preserves source sequence numbers, so exclusions can appear as
gaps in later JSONL analysis. Its command summary reports exclusions separately.

## Record a command

```bash
flowveil record --output capture --duration 30 -- /path/to/program --program-option
flowveil audit --capture capture --sensitive-path /absolute/private/path --format json
flowveil timeline --capture capture --limit 20
```

`record` requires Linux x86_64 (GNU or musl), kernel 5.6+ and `pidfd_getfd` permission for
its owned child. It checks permission at startup and does not change machine
security settings. `--duration` defaults to 30 seconds (1–3600), and `--max-tasks`
defaults to 128 (1–1024 simultaneous processes and threads). The command after
`--` is launched without a shell unless you explicitly launch one. Stdin is
closed; target stdout and stderr go to Flowveil's stderr, leaving JSON stdout
parseable. This is an on-demand diagnostic session, not background monitoring.

The output directory must be new and its parent must exist. It is created with
owner-only permissions (0700), with `events.jsonl` and `session.json` files (0600).
The bundle is published atomically without replacing an existing path. There is
no database step. `--capture` verifies event count, provenance, sequence, byte
length and SHA-256 before applying filters; the digest is a consistency check,
not independent authentication. The manifest remains in coverage even when the
selected event list is empty.

The deadline, Ctrl+C/SIGINT, SIGTERM, SIGHUP or task limit kills the owned command
tree and saves the admitted events with an explicit stop reason. `record` exits
0 when a recording was saved, including these cutoffs and a nonzero target exit;
inspect `recording.capture.stop_reason`, `root_exit_code`, and `root_exit_signal`
for the target result. Event/byte budget, permission, job-control, unsupported
architecture and I/O failures return 2 and discard the temporary bundle. An
abrupt recorder kill can leave a hidden `.flowveil-*` temporary directory; it is
not published as the requested output.

Recorded paths and endpoints are metadata, not content evidence. See the
[Linux guide](linux-collection.md) for covered syscalls and omissions.

## Audit

```bash
flowveil audit --db events.sqlite --app com.example.editor --window 30 --format json
flowveil audit --events events.jsonl --sensitive-path /Users/example/.ssh --format json
```

`--window` accepts 1–3600 seconds. `--sensitive-path` is repeatable and must be
absolute, with no `..` components. It classifies the exact file or descendants
of a directory using path components; it does not resolve symlinks or alter
stored events. The report records the selected policy and the basis for each
finding. Imported `sensitivity=high` annotations are also recognized.

`--app` matches the exact stored application ID. For the eslogger adapter this
is an executable path, for example
`/Applications/Example.app/Contents/MacOS/Example`. It does not automatically
include helper executables or child processes. Rules correlate only within one
process instance and source session. Network byte events can refer to existing
connections; Linux command capture supplies these for supported socket syscalls.

Audit and timeline share `--app`, `--process` (exact instance, not PID), `--session`,
`--since`, and `--until`. All selected conditions must match. Time bounds require
RFC3339 with a timezone and use `[since, until)`: the start is included and the
end excluded. The report records this scope. Rules examine only the selected
events, so a lower time bound can exclude earlier file-access context.

The text summary and audit JSON separate `sensitive_reads` from network
`findings`. Each read must match the sensitivity policy, have a complete path,
and report a successful `read` with `bytes_read > 0`. Each entry identifies
the source event, time, session, application, process instance, path, byte
count and sensitivity basis. Repeated reads count separately, even when
there is no network activity. An eligible open or a read with unknown byte
count can still contribute to a network candidate.

JSON reports also include evidence references, coverage, and policy.
Empty findings are not a clean bill of health. A candidate does not change the
command's exit status.

Coverage includes full available capture context for sessions represented by
the result. Gaps observed on another application, outside the selected time
range, or outside the displayed page remain visible. `capture_context` counts
can therefore exceed `events_examined` or the page size. They do not add events
to the detection input. Unrelated sessions are excluded.

## Local HTML report

```bash
flowveil report --capture capture --sensitive-path /absolute/private/path --output report.html
flowveil report --events samples/synthetic-events.jsonl --output example.html
flowveil report --db events.sqlite --app com.example.editor --output app-report.html --format json
```

`report` uses the same source selection, `--window`, `--sensitive-path` and input
budgets as `audit`. The HTML file includes all admitted events, sensitive reads,
findings, policy and coverage. The JSON status gives the number of reads in
`sensitive_reads`. Existing files are never overwritten. Open the report in
a modern browser; no server, framework installation or network access is needed.
View filters run locally within the exported scope and do not rerun detection.

`--format json` controls the export-status message on stdout. The artifact is
always HTML. `--max-report-bytes` defaults to 33,554,432 bytes (32 MiB), including
embedded evidence and assets. An input or output budget violation publishes no
report. HTML escapes untrusted data and restricts executable assets with a
file-local Content Security Policy. This does not authenticate the source.
See the [report guide](evidence-report.md) for interpretation and data handling.

## Timeline

```bash
flowveil timeline --db events.sqlite --app com.example.editor --format json
flowveil timeline --events events.jsonl --process captureA:101:2 --limit 20
flowveil timeline --db events.sqlite --limit 20 --after EVENT_ID --format json
flowveil audit --db events.sqlite --since 2026-11-12T10:00:00Z --until 2026-11-12T10:05:00Z
```

Sorting uses actual instants, then collector/session sequence order, with event
IDs breaking remaining display ties. A positive `--limit` requests a display page
and must not exceed `--max-events`. Database pages load only that page's event
payloads, even when the full history exceeds the audit input budget. JSON reports
include `total_events` for the scope, `truncated`, `has_more`, and `next_after`.
Continue with the same filters and `--after` set to `next_after`. Unknown cursors
and cursors outside the scope are errors. Each database page uses one read
snapshot; later pages can observe newly imported records. Start again to include
records inserted before an existing cursor.

Coverage aggregation scans the represented sessions' indexed metadata without
loading their other event payloads. Its time and disk reads grow with capture
size, while retained summaries grow with the number of represented sessions.

JSONL and recording bundles validate the whole bounded file before filtering or paging. An
audit never silently truncates; narrow its explicit scope or raise its input
budget. Without `--limit`, timeline also requires the selected input to fit.

## Import and replay

```bash
flowveil normalize --input capture.json --output events.jsonl --session captureA
flowveil ingest --events events.jsonl --db events.sqlite
```

Normalization accepts consecutive JSON objects, including pretty-printed
eslogger output. Supported event kinds are `exec`, `fork`, `exit`, and `open`.
Unsupported kinds, missing identity fields, malformed/truncated input, and
repeated or decreasing global sequences fail explicitly. No partial destination
is published on parse failure, and an existing output is never overwritten.

The session ID accepts ASCII letters, digits, hyphens, and underscores. Use a
unique ID for each original capture, one host, one boot, and one eslogger run.
Reuse it only for replay of that same capture. Use `--synthetic` for generated
fixtures. Observed sequence gaps are retained but do not measure total loss.

SQLite imports validate the whole JSONL input before opening the store, then
insert in one transaction. Identical replays add no events; conflicting event
IDs, conflicting process identities across imports, or reused source sequences
roll back the entire import. Read-only commands never create missing stores.
Unrelated SQLite databases are rejected without modification. New history files
carry an application marker and database schema version 2; event schema stays 1.1.

Recognized prototype/version 1 histories remain readable under the old batch
budget. Run `flowveil migrate --db events.sqlite` for indexed time filters and
pagination; opening a legacy store for ingestion also migrates it. Migration
validates and copies records one at a time in a transaction, preserving their
payloads. Malformed data or insufficient disk allowance rolls back the migration.
The copy temporarily needs space for both table versions inside the main-file
cap, plus SQLite's journal. Increase `--max-db-bytes` explicitly if needed.

## Exit codes

`0` indicates success (including candidate findings). `2` indicates invalid
arguments, malformed observations, conflicting evidence, or execution failure.
`--help` and `--version` are supported.

## Resource limits

Finding admission counts owned strings and record/reference storage before copying
IDs or hashing a new candidate. A short input can otherwise repeat one large ID
across many findings. This budget is separate from input and HTML output limits;
it is not an exact RSS or serialized-output quota. A failure returns no partial
finding report. The shared detection API uses the same default.

| Bound | Default | Override |
| --- | --- | --- |
| Input events per command | 20,000 | `--max-events N` |
| Encoded input bytes | 16 MiB | `--max-bytes N` |
| Retained candidate finding data | 16 MiB | `--max-finding-bytes N` |
| Inventory filesystem entries, including roots and unmatched entries | 20,000 | `scan --max-entries N` |
| Retained inventory metadata bytes | 16 MiB | `--max-bytes N` |
| Single encoded record | 256 KiB | Fixed CLI limit |
| Normalized or recorded event bytes | 16 MiB | Shares `--max-bytes N` |
| Command capture duration | 30 seconds | `record --duration N` (maximum 3600) |
| Simultaneous traced processes/threads | 128 | `record --max-tasks N` (maximum 1024) |
| SQLite main history file | 128 MiB | `ingest` / `migrate --max-db-bytes N` |

All sizes in flags are bytes. The global input limits must be positive and can
appear before or after the command. `doctor --format json` lists current input
limits. Raising limits explicitly allows larger allocations and outputs.

```bash
flowveil audit --events events.jsonl --max-events 40000 --max-bytes 33554432
flowveil ingest --events events.jsonl --db events.sqlite --max-db-bytes 268435456
```

JSONL budgets cover the whole input, including records excluded by `--app` and
whitespace. Current SQLite audit budgets cover the selected scope's payloads;
timeline page budgets cover only the displayed page's payloads. Older stores
need migration to apply all filters before loading payloads.
SQLite import also checks serialized payloads, which can differ in size from
original JSON formatting. Record budgets include line endings in JSONL;
eslogger object budgets exclude whitespace between objects, but the total input
budget includes that whitespace.

A limit violation returns exit code 2 and no successful partial report.
Normalization and recording discard their temporary destinations on event/byte
budget failure; recording also terminates the owned command tree. Transactional SQLite imports
roll back on input or database-growth failures and retain existing evidence.
SQLite may report a database/disk-full error when its page-count cap is reached;
check `--max-db-bytes` as well as available disk space. A database already larger
than the selected write cap is not reduced or overwritten. Reading existing
history is governed by query budgets, not the write-size cap.

The database cap covers the main file's pages. SQLite journals/WAL and query sorts can temporarily
need additional disk space; this is not a total filesystem quota. There is no
automatic history deletion or retention service. Byte/count caps constrain inputs,
not exact heap use; JSON decoding, sorting, and results add memory overhead.
