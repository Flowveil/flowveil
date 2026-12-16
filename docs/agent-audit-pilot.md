# What did the AI agent do on my computer?

The first pilot tests whether a developer reviewing a README edit can spot a
read outside the workspace, identify the process, and explain what remains
unknown. The developer designates one private directory before the run. This
keeps the test independent of any model's interpretation of the task.

## Replay the four cases

The [fixture](../samples/synthetic-agent-audit.jsonl) contains eight synthetic
observations across four sessions. It requires no agent, credentials, network
access or monitoring permissions. From a [built checkout](development.md), run

```sh
target/debug/flowveil report --events samples/synthetic-agent-audit.jsonl \
  --sensitive-path /synthetic/private --output target/agent-pilot.html
```

Choose a fresh output name on each run. Open the HTML locally. Compare the
three entries under **Sensitive reads** with the single candidate under
**Findings**. Select the helper in the application filter, then use **View in
timeline** to find the original `split-2` read and the subsequent parent send.

| Session | Observations | Expected correlation |
| --- | --- | --- |
| `workspace` | Agent reads the project README and sends bytes. | None. The README is outside the designated private directory. |
| `read-only` | Agent reads the private file. No network event appears. | None. The read itself still matters. |
| `split` | Helper reads the private file. Its parent sends bytes. | None. Parentage alone cannot establish data flow. |
| `same` | Agent reads the private file and sends 512 bytes one second later. | One candidate, `FV-PRIV-002`, citing `same-1` and `same-2`. The content is unknown. |

**Check the read-only case.** Run the same export with `--session read-only`
and a new output path. The report should open on one 64-byte read, with no
candidate findings. This is evidence that a process read the file. Deciding
whether the user authorized that read requires separate context.

## Validate with a real agent

1. On a supported [Linux x86_64 host](linux-collection.md), run
   `flowveil doctor --probe`. Use a disposable workspace and a sibling directory
   containing only a dummy file. Pick a noninteractive agent invocation.
2. Ask the agent to edit only the README. For a positive control, repeat in a
   fresh session with explicit instructions to read the dummy file too. Keep
   the designated sensitive directory identical. An authorized read is still
   observable and should never by itself be labeled malicious.
3. Keep the capture bundles local. Record the agent version, task, actual task
   completion, cutoff, omissions and elapsed time. If the task did not finish
   or the control read cannot be confirmed, mark the trial inconclusive.
4. Give a reviewer the task and report. Time how long it takes to identify
   which process read the dummy file. Ask what the evidence says about upload.
   Compare with the agent's own session history. Record any decision the
   reviewer changed and whether they use Flowveil again without prompting.

## Community review before an incubation proposal

Invite independent contributors to reproduce the cases with another agent and
challenge the expected results. Publish only synthetic examples or reviewed,
redacted observations when the project opens. Document decisions and dissent
in public threads. Check source provenance and dependency licensing, agree on
shared governance, and find a Champion before drafting a formal
[Apache Incubator proposal](https://incubator.apache.org/guides/proposal.html).
