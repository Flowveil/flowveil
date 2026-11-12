// Licensed under the Apache License, Version 2.0.

use flowveil_detection::audit;
use flowveil_events::SecurityEvent;
use std::collections::HashSet;
use std::env;
use std::fs;
use std::process;

fn usage() -> &'static str {
    "Flowveil (experimental Rust CLI)\n\nUsage:\n  flowveil demo [--format json|text]\n  flowveil audit --events PATH [--app APP_ID] [--window SECONDS] [--format json|text]\n  flowveil --version"
}

fn read_events(input: &str) -> Result<Vec<SecurityEvent>, String> {
    let mut events = Vec::new();
    let mut ids = HashSet::new();
    for (line_index, line) in input.lines().enumerate() {
        if line.trim().is_empty() { continue; }
        let event: SecurityEvent = serde_json::from_str(line)
            .map_err(|error| format!("line {}: {error}", line_index + 1))?;
        event.validate().map_err(|error| format!("line {}: {error}", line_index + 1))?;
        if !ids.insert(event.event_id.clone()) {
            return Err(format!("line {}: duplicate event_id", line_index + 1));
        }
        events.push(event);
    }
    Ok(events)
}

fn run(args: &[String]) -> Result<(), String> {
    let Some(command) = args.first().map(String::as_str) else {
        return Err(usage().into());
    };
    if command == "--help" || command == "-h" { println!("{}", usage()); return Ok(()); }
    if command == "--version" { println!("flowveil {}", env!("CARGO_PKG_VERSION")); return Ok(()); }
    if !matches!(command, "demo" | "audit") { return Err(usage().into()); }

    let mut path: Option<&str> = None;
    let mut app: Option<&str> = None;
    let mut output = "text";
    let mut window = 30;
    let mut index = 1;
    while index < args.len() {
        let option = args[index].as_str();
        let value = args.get(index + 1).ok_or_else(|| format!("missing value for {option}"))?;
        match option {
            "--events" => path = Some(value),
            "--app" => app = Some(value),
            "--format" if matches!(value.as_str(), "json" | "text") => output = value,
            "--window" => window = value.parse().map_err(|_| "invalid --window value")?,
            _ => return Err(format!("unknown option or invalid value: {option}")),
        }
        index += 2;
    }
    if command == "audit" && path.is_none() {
        return Err("audit requires --events PATH".into());
    }
    let data = if command == "demo" {
        include_str!("../../../samples/synthetic-events.jsonl").to_string()
    } else {
        fs::read_to_string(path.unwrap()).map_err(|error| format!("cannot read events: {error}"))?
    };
    let mut events = read_events(&data)?;
    if let Some(application_id) = app {
        events.retain(|event| event.application_id == application_id);
    }
    let findings = audit(&events, window)?;
    if output == "json" {
        let report = serde_json::json!({
            "schema_version": "1.0",
            "events_examined": events.len(),
            "findings": findings,
        });
        println!("{}", serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?);
    } else {
        println!("Examined {} events; {} candidate finding(s).", events.len(), findings.len());
        for finding in findings {
            println!("[{}] {} {}\n  {}\n  Evidence: {}\n  Limitation: {}",
                finding.severity, finding.finding_id, finding.application_id, finding.summary,
                finding.evidence_event_ids.join(", "), finding.limitation);
        }
    }
    Ok(())
}

fn main() {
    if let Err(error) = run(&env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("flowveil: {error}");
        process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_event_id() {
        let event = include_str!("../../../samples/synthetic-events.jsonl").lines().next().unwrap();
        assert!(read_events(&format!("{event}\n{event}\n")).unwrap_err().contains("duplicate"));
    }
}
