// Licensed under the Apache License, Version 2.0.

mod display;
mod doctor;
mod html_report;
mod record;
#[cfg(target_os = "macos")]
mod watch;

use chrono::{DateTime, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};
use flowveil_collectors::{
    allowlist::FileAllowlist,
    capabilities,
    eslogger::EsloggerCollector,
    inventory, read_events_with_limits,
    recording::{command_limitations, read_recording, RecordingManifest},
    Collector,
};
use flowveil_detection::{inspect, AuditResult, DEFAULT_MAX_FINDING_BYTES};
use flowveil_events::{
    batch::EventBatch,
    coverage::{retain_relevant_captures, CaptureCoverage},
    limits::{InputBudget, InputLimits, DEFAULT_MAX_BYTES, DEFAULT_MAX_EVENTS},
    query::EventQuery,
    SecurityEvent,
};
use flowveil_storage::{EventPage, EventStore, DEFAULT_MAX_DB_BYTES};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::PathBuf;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Parser)]
#[command(
    version,
    about = "Local-first runtime security auditing with inspectable evidence"
)]
struct Cli {
    #[arg(long, global = true, default_value_t = DEFAULT_MAX_EVENTS, help = "Maximum input events; exceeding this fails instead of truncating")]
    max_events: usize,
    #[arg(long, global = true, default_value_t = DEFAULT_MAX_BYTES, help = "Maximum event input/output bytes or retained inventory metadata bytes")]
    max_bytes: usize,
    #[arg(long, global = true, default_value_t = DEFAULT_MAX_FINDING_BYTES, help = "Maximum retained candidate finding data; checked before copying repeated evidence IDs")]
    max_finding_bytes: usize,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Default, ValueEnum)]
enum Format {
    #[default]
    Text,
    Json,
}

#[derive(Args)]
struct Output {
    #[arg(long, value_enum, default_value = "text")]
    format: Format,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct Input {
    #[arg(long, help = "Normalized JSONL event file")]
    events: Option<PathBuf>,
    #[arg(long, help = "Existing local SQLite event store")]
    db: Option<PathBuf>,
    #[arg(
        long,
        help = "Recording directory containing events.jsonl and session.json"
    )]
    capture: Option<PathBuf>,
}

#[derive(Args, Default)]
struct Selection {
    #[arg(long)]
    app: Option<String>,
    #[arg(long, help = "Exact process instance ID, not a PID")]
    process: Option<String>,
    #[arg(long, help = "Exact capture session ID")]
    session: Option<String>,
    #[arg(long, help = "Inclusive RFC3339 timestamp with timezone")]
    since: Option<DateTime<Utc>>,
    #[arg(long, help = "Exclusive RFC3339 timestamp with timezone")]
    until: Option<DateTime<Utc>>,
}

impl Selection {
    fn query(&self) -> EventQuery<'_> {
        EventQuery {
            application_id: self.app.as_deref(),
            process_instance_id: self.process.as_deref(),
            session_id: self.session.as_deref(),
            since: self.since,
            until: self.until,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Manage an opt-in background monitor for selected macOS executables.
    #[cfg(target_os = "macos")]
    Monitor(watch::monitor::Monitor),
    /// Sample an existing owned process tree on macOS. No file contents or arguments.
    #[cfg(target_os = "macos")]
    Watch {
        #[arg(long, value_parser=clap::value_parser!(u32).range(1..))]
        pid: u32,
        #[arg(long, help = "New private directory for a self-refreshing index.html")]
        output: PathBuf,
        #[arg(long,default_value_t=300,value_parser=clap::value_parser!(u64).range(1..=3600))]
        duration: u64,
        #[arg(long, help = "File exclusions applied before building snapshots")]
        allowlist: Option<PathBuf>,
    },
    /// Export an offline HTML investigation with linked findings and event metadata.
    Report {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        selection: Selection,
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(i64).range(1..=3600))]
        window: i64,
        #[arg(long, help = "Sensitive absolute file or directory path; repeatable")]
        sensitive_path: Vec<String>,
        #[arg(
            long,
            help = "New private HTML file; existing paths are never overwritten"
        )]
        output: PathBuf,
        #[arg(long, default_value_t = html_report::DEFAULT_MAX_REPORT_BYTES, help = "Maximum HTML output bytes, including embedded evidence")]
        max_report_bytes: usize,
        #[arg(
            long,
            value_enum,
            default_value = "text",
            help = "Format of the export status printed to stdout"
        )]
        format: Format,
    },
    /// Observe a new noninteractive Linux command and its descendants.
    Record {
        #[arg(
            long,
            help = "Explicit file allowlist JSON applied before writing events"
        )]
        allowlist: Option<PathBuf>,
        #[arg(
            long,
            help = "New private recording directory; existing paths are never replaced"
        )]
        output: PathBuf,
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=3600), help = "Maximum seconds; the owned command tree is killed at this deadline")]
        duration: u64,
        #[arg(long, default_value_t = 128, value_parser = clap::value_parser!(u16).range(1..=1024), help = "Maximum simultaneous traced processes and threads")]
        max_tasks: u16,
        #[arg(long, value_enum, default_value = "text")]
        format: Format,
        #[arg(last = true, required = true, num_args = 1.., allow_hyphen_values = true, help = "Command and arguments after --; arguments are not saved in events")]
        command: Vec<OsString>,
    },
    /// Audit the bundled synthetic example.
    Demo {
        #[command(flatten)]
        output: Output,
    },
    /// Audit imported observations; findings are candidates, not verified exfiltration.
    Audit {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        selection: Selection,
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(i64).range(1..=3600))]
        window: i64,
        #[arg(
            long,
            help = "Sensitive absolute file or directory path; repeatable; does not alter evidence"
        )]
        sensitive_path: Vec<String>,
        #[command(flatten)]
        output: Output,
    },
    /// Import normalized JSONL into SQLite atomically.
    Ingest {
        #[arg(long)]
        events: PathBuf,
        #[arg(long)]
        db: PathBuf,
        #[arg(long, default_value_t = DEFAULT_MAX_DB_BYTES, help = "Maximum SQLite main database size; temporary journal space is additional")]
        max_db_bytes: u64,
        #[command(flatten)]
        output: Output,
    },
    /// Upgrade an existing history file transactionally for indexed queries.
    Migrate {
        #[arg(long)]
        db: PathBuf,
        #[arg(long, default_value_t = DEFAULT_MAX_DB_BYTES)]
        max_db_bytes: u64,
        #[command(flatten)]
        output: Output,
    },
    /// Show a chronological, evidence-referenced event timeline.
    Timeline {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        selection: Selection,
        #[arg(
            long,
            help = "Maximum displayed events; database pages load only this many payloads"
        )]
        limit: Option<usize>,
        #[arg(
            long,
            requires = "limit",
            help = "Continue after this event ID within the same scope"
        )]
        after: Option<String>,
        #[command(flatten)]
        output: Output,
    },
    /// Read application directory entries without running applications.
    Scan {
        #[arg(
            long,
            help = "Directory to inventory; repeatable; defaults to platform application roots"
        )]
        root: Vec<PathBuf>,
        #[arg(long, default_value_t = inventory::DEFAULT_MAX_ENTRIES, help = "Maximum filesystem entries examined, including requested roots and unmatched entries")]
        max_entries: usize,
        #[command(flatten)]
        output: Output,
    },
    /// Report implemented capabilities and unavailable native collectors.
    Doctor {
        #[arg(
            long,
            help = "Launch a bounded /bin/true command to check native capture access; no recording is saved"
        )]
        probe: bool,
        #[command(flatten)]
        output: Output,
    },
    /// Normalize an offline macOS eslogger capture (exec, fork, exit, open).
    Normalize {
        #[arg(
            long,
            help = "Explicit file allowlist JSON applied before writing events"
        )]
        allowlist: Option<PathBuf>,
        #[arg(long)]
        input: PathBuf,
        #[arg(long, help = "New JSONL file; existing files are never overwritten")]
        output: PathBuf,
        #[arg(
            long,
            help = "Unique capture ID; reuse only for replay of the same capture"
        )]
        session: String,
        #[arg(long, help = "Mark all output events as synthetic test evidence")]
        synthetic: bool,
        #[arg(long, value_enum, default_value = "text")]
        format: Format,
    },
}

struct LoadedEvents {
    batch: EventBatch,
    recording: Option<RecordingManifest>,
}

fn load(input: &Input, query: &EventQuery<'_>, limits: InputLimits) -> Result<LoadedEvents> {
    query.validate()?;
    if let Some(path) = &input.db {
        return Ok(LoadedEvents {
            batch: EventStore::open_read_only(path)?.select_batch(query, limits)?,
            recording: None,
        });
    }
    let (events, recording) = if let Some(path) = &input.capture {
        let recording = read_recording(path, limits)?;
        (recording.events, Some(recording.manifest))
    } else {
        let path = input.events.as_ref().ok_or("missing event source")?;
        (
            read_events_with_limits(BufReader::new(File::open(path)?), limits)?,
            None,
        )
    };
    let mut batch = EventBatch::new(events);
    batch.events.retain(|event| query.matches(event));
    batch.events.sort_by(flowveil_events::batch::event_order);
    retain_relevant_captures(&mut batch.captures, &batch.events);
    Ok(LoadedEvents { batch, recording })
}

fn timeline(
    input: &Input,
    query: &EventQuery<'_>,
    limit: Option<usize>,
    after: Option<&str>,
    limits: InputLimits,
) -> Result<(EventPage, Option<RecordingManifest>)> {
    if limit.is_some_and(|limit| limit == 0 || limit > limits.max_events) {
        return Err("--limit must be positive and no larger than --max-events".into());
    }
    if let (Some(path), Some(limit)) = (&input.db, limit) {
        return Ok((
            EventStore::open_read_only(path)?.page(query, limit, after, limits)?,
            None,
        ));
    }
    let LoadedEvents {
        batch: EventBatch {
            mut events,
            mut captures,
        },
        recording,
    } = load(input, query, limits)?;
    let total_events = events.len() as u64;
    if let Some(id) = after {
        let position = events
            .iter()
            .position(|event| event.event_id == id)
            .ok_or("--after event does not exist in the selected scope")?;
        events.drain(..=position);
    }
    let has_more = limit.is_some_and(|limit| events.len() > limit);
    if let Some(limit) = limit {
        events.truncate(limit);
    }
    let next_after = events
        .last()
        .filter(|_| has_more)
        .map(|event| event.event_id.clone());
    retain_relevant_captures(&mut captures, &events);
    Ok((
        EventPage {
            events,
            captures,
            total_events,
            has_more,
            next_after,
        },
        recording,
    ))
}

fn coverage(
    events: &[SecurityEvent],
    captures: &[CaptureCoverage],
    recording: Option<&RecordingManifest>,
) -> Value {
    let event_types: BTreeSet<_> = events
        .iter()
        .map(|event| {
            serde_json::to_value(&event.event_type)
                .unwrap()
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    let sessions: BTreeSet<_> = events
        .iter()
        .filter_map(|e| e.source.as_ref().map(|s| &s.session_id))
        .collect();
    let mut gaps = 0_u64;
    let mut gap_count_saturated = captures.iter().any(|capture| capture.gap_count_saturated);
    let legacy_gaps = events
        .iter()
        .filter(|event| event.source.is_none())
        .filter_map(|event| {
            event
                .attributes
                .get("source_sequence_gap")
                .and_then(Value::as_u64)
        });
    for gap in captures
        .iter()
        .map(|capture| capture.observed_sequence_gaps)
        .chain(legacy_gaps)
    {
        gap_count_saturated |= gaps.checked_add(gap).is_none();
        gaps = gaps.saturating_add(gap);
    }
    let mut result = json!({
        "mode": "imported", "live_collection": false,
        "event_types_present": event_types, "capture_sessions": sessions,
        "events_without_provenance": events.iter().filter(|e| e.source.is_none()).count(),
        "synthetic_events": events.iter().filter(|e| e.source.as_ref().is_some_and(|s| s.synthetic)).count(),
        "observed_sequence_gaps": gaps, "total_dropped_events": null,
        "gap_count_saturated": gap_count_saturated,
        "capture_context": captures,
        "sequence_gap_scope": "All available observations in capture sessions represented by this result, plus selected legacy records without provenance.",
        "limitations": [
            "Imported observations are not independently authenticated and may be incomplete.",
            "Sequence gaps cover only observed records; zero does not establish lossless collection.",
            "No findings does not imply no risk. File opens, connection observations and byte counts do not prove content transfer."
        ]
    });
    if let Some(recording) = recording {
        result["mode"] = json!("recorded_command");
        result["recording"] = json!(recording);
        result["metadata_failures"] = json!(recording.capture.metadata_failures);
        result["limitations"]
            .as_array_mut()
            .unwrap()
            .extend(command_limitations().iter().map(|value| json!(value)));
    }
    result
}

fn print_json(value: &impl serde::Serialize) -> Result<()> {
    display::json(value).map_err(Into::into)
}

fn audit_summary(events: usize, audit: &AuditResult<'_>) -> String {
    let count = |n: usize, label: &str| format!("{n} {label}{}", if n == 1 { "" } else { "s" });
    format!(
        "{}, {}, {}",
        count(events, "event"),
        count(audit.sensitive_reads.len(), "sensitive read"),
        count(audit.findings.len(), "candidate finding"),
    )
}

fn report(
    loaded: LoadedEvents,
    window: i64,
    paths: &[String],
    format: Format,
    scope: &EventQuery<'_>,
    max_finding_bytes: usize,
) -> Result<()> {
    let LoadedEvents {
        batch: EventBatch { events, captures },
        recording,
    } = loaded;
    let event_coverage = coverage(&events, &captures, recording.as_ref());
    let audit = inspect(&events, window, paths, max_finding_bytes)?;
    if matches!(format, Format::Json) {
        #[derive(Serialize)]
        struct Report<'a> {
            schema_version: &'static str,
            events_examined: usize,
            policy: Value,
            coverage: Value,
            #[serde(flatten)]
            audit: &'a AuditResult<'a>,
        }
        return print_json(&Report {
            schema_version: "1.1",
            events_examined: events.len(),
            policy: json!({"window_seconds": window, "sensitive_paths": paths, "scope": scope, "max_finding_bytes": max_finding_bytes}),
            coverage: event_coverage,
            audit: &audit,
        });
    }
    display::line(format_args!(
        "Audit summary: {}.",
        audit_summary(events.len(), &audit)
    ))?;
    for read in audit.sensitive_reads {
        display::line(format_args!(
            "[sensitive read] {} · {} bytes · {}\n  Application: {} · Process: {} · Session: {}\n  Evidence: {} · Sensitivity: {}",
            read.timestamp,
            read.bytes_read,
            display::visible(read.resource),
            display::visible(read.application_id),
            display::visible(read.process_instance_id),
            display::visible(read.session_id.unwrap_or("unknown")),
            display::visible(read.event_id),
            read.sensitivity_basis
        ))?;
    }
    for finding in audit.findings {
        display::line(format_args!(
            "[{}] {} {}\n  {}\n  Evidence: {}\n  Sensitivity: {}\n  Limitation: {}",
            finding.severity,
            display::visible(finding.finding_id),
            display::visible(finding.application_id),
            display::visible(finding.summary),
            display::visible(finding.evidence_event_ids.join(", ")),
            display::visible(finding.sensitivity_basis),
            display::visible(finding.limitation)
        ))?;
    }
    display::line(format_args!("Coverage: {} observed sequence gap(s) across {} represented capture(s); completeness is unknown.", event_coverage["observed_sequence_gaps"], captures.len()))?;
    if let Some(recording) = recording {
        display::line(format_args!(
            "Recording ended: {:?}; detected metadata omissions: {}; allowlisted file events: {}.",
            recording.capture.stop_reason,
            recording.capture.metadata_failures,
            recording.capture.excluded_file_events
        ))?;
    }
    display::line(format_args!("No findings does not imply no risk."))?;
    Ok(())
}

fn run(cli: Cli) -> Result<()> {
    if cli.max_events == 0 || cli.max_bytes == 0 {
        return Err("--max-events and --max-bytes must be positive".into());
    }
    let limits = InputLimits {
        max_events: cli.max_events,
        max_bytes: cli.max_bytes,
        ..InputLimits::default()
    };
    match cli.command {
        #[cfg(target_os = "macos")]
        Command::Monitor(monitor) => monitor.run(limits),
        #[cfg(target_os = "macos")]
        Command::Watch {
            pid,
            output,
            duration,
            allowlist,
        } => watch::run(
            pid,
            output,
            duration,
            FileAllowlist::load(allowlist.as_deref())?,
            limits,
        ),
        Command::Report {
            input,
            selection,
            window,
            sensitive_path,
            output,
            max_report_bytes,
            format,
        } => {
            let loaded = load(&input, &selection.query(), limits)?;
            let audit = inspect(
                &loaded.batch.events,
                window,
                &sensitive_path,
                cli.max_finding_bytes,
            )?;
            let evidence = html_report::Evidence {
                format_version: "1.0",
                generated_at: Utc::now(),
                events_examined: loaded.batch.events.len(),
                policy: json!({"window_seconds": window, "sensitive_paths": sensitive_path, "scope": selection.query(), "max_finding_bytes": cli.max_finding_bytes}),
                coverage: coverage(
                    &loaded.batch.events,
                    &loaded.batch.captures,
                    loaded.recording.as_ref(),
                ),
                audit: &audit,
                events: &loaded.batch.events,
            };
            let bytes = html_report::write(&output, &evidence, max_report_bytes)?;
            if matches!(format, Format::Json) {
                return print_json(
                    &json!({"output": output, "bytes_written": bytes, "events_examined": evidence.events_examined, "sensitive_reads": audit.sensitive_reads.len(), "candidate_findings": audit.findings.len(), "offline": true}),
                );
            }
            display::line(format_args!(
                "Saved local evidence report: {} ({}).",
                display::visible(output.display()),
                audit_summary(evidence.events_examined, &audit)
            ))?;
            display::line(format_args!(
                "Open the HTML file in a browser; no server or network connection is required."
            ))?;
            Ok(())
        }
        Command::Record {
            allowlist,
            output,
            duration,
            max_tasks,
            format,
            command,
        } => record::run(
            record::Options {
                allowlist: FileAllowlist::load(allowlist.as_deref())?,
                output,
                duration,
                max_tasks,
                format,
                command,
            },
            limits,
        ),
        Command::Demo { output } => {
            let events = read_events_with_limits(
                include_bytes!("../../../samples/synthetic-events.jsonl").as_slice(),
                limits,
            )?;
            report(
                LoadedEvents {
                    batch: EventBatch::new(events),
                    recording: None,
                },
                30,
                &[],
                output.format,
                &EventQuery::default(),
                cli.max_finding_bytes,
            )
        }
        Command::Audit {
            input,
            selection,
            window,
            sensitive_path,
            output,
        } => report(
            load(&input, &selection.query(), limits)?,
            window,
            &sensitive_path,
            output.format,
            &selection.query(),
            cli.max_finding_bytes,
        ),
        Command::Ingest {
            events,
            db,
            max_db_bytes,
            output,
        } => {
            let events = read_events_with_limits(BufReader::new(File::open(events)?), limits)?;
            let inserted = EventStore::open_with_max_bytes(&db, max_db_bytes)?
                .ingest_with_limits(&events, limits)?;
            if matches!(output.format, Format::Json) {
                return print_json(
                    &json!({"events_read": events.len(), "events_inserted": inserted}),
                );
            }
            display::line(format_args!(
                "Imported {inserted} new event(s) from {} input event(s).",
                events.len()
            ))?;
            Ok(())
        }
        Command::Migrate {
            db,
            max_db_bytes,
            output,
        } => {
            // Verify existence and format before taking the writable path.
            EventStore::open_read_only(&db)?;
            EventStore::open_with_max_bytes(&db, max_db_bytes)?;
            if matches!(output.format, Format::Json) {
                return print_json(&json!({"database": db, "database_schema_version": 2}));
            }
            display::line(format_args!(
                "History schema is up to date (version 2): {}",
                display::visible(db.display())
            ))?;
            Ok(())
        }
        Command::Timeline {
            input,
            selection,
            limit,
            after,
            output,
        } => {
            let query = selection.query();
            let (page, recording) = timeline(&input, &query, limit, after.as_deref(), limits)?;
            let event_coverage = coverage(&page.events, &page.captures, recording.as_ref());
            if matches!(output.format, Format::Json) {
                #[derive(Serialize)]
                struct Timeline<'a> {
                    schema_version: &'static str,
                    total_events: u64,
                    truncated: bool,
                    has_more: bool,
                    next_after: Option<&'a str>,
                    scope: EventQuery<'a>,
                    coverage: Value,
                    events: &'a [SecurityEvent],
                }
                return print_json(&Timeline {
                    schema_version: "1.1",
                    total_events: page.total_events,
                    truncated: (page.events.len() as u64) < page.total_events,
                    has_more: page.has_more,
                    next_after: page.next_after.as_deref(),
                    scope: query,
                    coverage: event_coverage,
                    events: &page.events,
                });
            }
            display::line(format_args!(
                "Showing {} of {} event(s) in scope; imported observations.",
                page.events.len(),
                page.total_events
            ))?;
            if let Some(recording) = recording {
                display::line(format_args!(
                    "Recording ended: {:?}; detected metadata omissions: {}; allowlisted file events: {}.",
                    recording.capture.stop_reason, recording.capture.metadata_failures, recording.capture.excluded_file_events
                ))?;
            }
            for event in page.events {
                display::line(format_args!(
                    "{} {} {} {} {}",
                    event.timestamp,
                    display::visible(event.event_id),
                    serde_json::to_value(&event.event_type)?.as_str().unwrap(),
                    display::visible(event.process_instance_id),
                    display::visible(event.resource)
                ))?;
            }
            if let Some(cursor) = page.next_after {
                match display::shell_argument(&cursor) {
                    Some(argument) => display::line(format_args!("More events: repeat the same scope with --after {argument}"))?,
                    None => display::line(format_args!("More events: --format json provides the exact next_after cursor; displayed controls are escaped."))?,
                }
            }
            Ok(())
        }
        Command::Scan {
            root,
            max_entries,
            output,
        } => {
            let roots = if root.is_empty() {
                inventory::default_roots()
            } else {
                root
            };
            let inventory_limits = inventory::InventoryLimits {
                max_entries,
                max_bytes: cli.max_bytes,
            };
            let result = inventory::inventory_with_limits(&roots, inventory_limits)?;
            if matches!(output.format, Format::Json) {
                return print_json(
                    &json!({"schema_version": "1.1", "type": "inventory", "platform": std::env::consts::OS,
                    "applications": result.applications, "warnings": result.warnings, "entries_examined": result.entries_examined,
                    "limits": inventory_limits, "capabilities": capabilities()}),
                );
            }
            display::line(format_args!(
                "Found {} application entries after examining {} filesystem entries; directory inventory only.",
                result.applications.len(), result.entries_examined
            ))?;
            for application in result.applications {
                display::line(format_args!(
                    "  {}: {}",
                    display::visible(application.name),
                    display::visible(application.path.display())
                ))?;
            }
            for warning in result.warnings {
                display::line(format_args!("  Note: {}", display::visible(warning)))?;
            }
            Ok(())
        }
        Command::Doctor { probe, output } => {
            let native_probe = probe.then(doctor::native_probe);
            if matches!(output.format, Format::Json) {
                return print_json(
                    &json!({"platform": std::env::consts::OS, "version": env!("CARGO_PKG_VERSION"),
                    "capabilities": capabilities(), "input_limits": limits, "default_max_db_bytes": DEFAULT_MAX_DB_BYTES, "native_permissions": native_probe.as_ref().map_or("checked_when_recording_starts", |result| result["status"].as_str().unwrap_or("unknown")), "native_probe": native_probe}),
                );
            }
            display::line(format_args!(
                "Flowveil {} on {}",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS
            ))?;
            for capability in capabilities() {
                let state = if capability.supported {
                    "SUPPORTED"
                } else {
                    "UNAVAILABLE"
                };
                display::line(format_args!(
                    "{state}: {} — {}",
                    capability.name, capability.limitations
                ))?;
            }
            if let Some(result) = native_probe {
                display::line(format_args!(
                    "Command capture probe: {} — {}",
                    result["status"].as_str().unwrap_or("unknown"),
                    display::visible(result["detail"].as_str().unwrap_or("no detail"))
                ))?;
            }
            Ok(())
        }
        Command::Normalize {
            allowlist,
            input,
            output,
            session,
            synthetic,
            format,
        } => {
            let allowlist = FileAllowlist::load(allowlist.as_deref())?;
            let mut excluded = 0_u64;
            let mut collector = EsloggerCollector::with_limits(
                BufReader::new(File::open(&input)?),
                &session,
                synthetic,
                limits,
            )?;
            let parent = output
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
            let mut count = 0;
            let mut output_budget = InputBudget::new(limits);
            {
                let mut writer = BufWriter::new(temporary.as_file_mut());
                while let Some(event) = collector.next_event()? {
                    if event.event_type == flowveil_events::EventType::FileAccess
                        && allowlist.excludes(&event.application_id, &event.resource)
                    {
                        excluded += 1;
                        continue;
                    }
                    let encoded = serde_json::to_vec(&event)?;
                    output_budget.add_bytes(encoded.len() + 1)?;
                    output_budget.add_record(encoded.len() + 1)?;
                    writer.write_all(&encoded)?;
                    writeln!(writer)?;
                    count += 1;
                }
                writer.flush()?;
            }
            temporary.as_file().sync_all()?;
            temporary
                .persist_noclobber(&output)
                .map_err(|error| error.error)?;
            if matches!(format, Format::Json) {
                return print_json(
                    &json!({"events_written": count, "excluded_file_events":excluded, "observed_sequence_gaps": collector.observed_sequence_gaps,
                    "output": output, "network_events_available": false, "total_dropped_events": null}),
                );
            }
            display::line(format_args!("Normalized {count} event(s); {excluded} file event(s) excluded by allowlist; {} observed sequence gap(s). No network coverage; total loss is unknown.", collector.observed_sequence_gaps))?;
            Ok(())
        }
    }
}

fn main() {
    if let Err(error) = run(Cli::parse()) {
        if error
            .downcast_ref::<display::OutputError>()
            .is_some_and(|error| error.0.kind() == std::io::ErrorKind::BrokenPipe)
        {
            return;
        }
        let _ = writeln!(
            std::io::stderr().lock(),
            "flowveil: {}",
            display::visible(error)
        );
        std::process::exit(2);
    }
}
