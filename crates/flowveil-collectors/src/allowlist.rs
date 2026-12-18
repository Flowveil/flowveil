// Licensed under the Apache License, Version 2.0.

//! Opt-in file exclusions. Never use the executable name alone as a trust signal.
use serde::Deserialize;
use std::collections::HashSet;
use std::io::{self, Read};
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Agent {
    executable: String,
    paths: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileAllowlist {
    files: HashSet<String>,
    agents: Vec<Agent>,
}

fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains('\0')
        && path[1..].split('/').all(|s| !matches!(s, "" | "." | ".."))
}

// A single star per path component. No recursive matching or regex backtracking.
fn matches_path(pattern: &str, resource: &str) -> bool {
    let mut parts = resource.split('/');
    for component in pattern.split('/') {
        let Some(value) = parts.next() else {
            return false;
        };
        let matches = match component.split_once('*') {
            Some((prefix, suffix)) => value
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.ends_with(suffix)),
            None => value == component,
        };
        if !matches {
            return false;
        }
    }
    parts.next().is_none()
}

impl FileAllowlist {
    pub fn rule_count(&self) -> usize {
        self.files.len() + self.agents.iter().map(|a| a.paths.len()).sum::<usize>()
    }
    pub fn load(path: Option<&Path>) -> io::Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let invalid = |message| io::Error::new(io::ErrorKind::InvalidInput, message);
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(65537)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 65536 {
            return Err(invalid("allowlist exceeds 64 KiB"));
        }
        let mut config: Self = serde_json::from_slice(&bytes)
            .map_err(|_| invalid("invalid allowlist JSON or unknown field"))?;
        if config
            .files
            .iter()
            .any(|p| !valid_path(p) || p.contains('*'))
        {
            return Err(invalid("allowlist files must be exact absolute paths"));
        }
        for agent in &mut config.agents {
            let exe = &agent.executable;
            if exe.trim().is_empty()
                || exe.contains(['*', '\0'])
                || (exe.contains('/') && !valid_path(exe))
                || agent.paths.is_empty()
            {
                return Err(invalid("invalid allowlist executable or missing paths"));
            }
            for pattern in &mut agent.paths {
                if let Some(relative) = pattern.strip_prefix("~/") {
                    let home =
                        std::env::var("HOME").map_err(|_| invalid("allowlist requires HOME"))?;
                    if !valid_path(&home) || home.contains('*') {
                        return Err(invalid("invalid HOME for allowlist"));
                    }
                    *pattern = format!("{home}/{relative}");
                }
                if !valid_path(pattern)
                    || pattern.split('/').any(|part| part.matches('*').count() > 1)
                {
                    return Err(invalid("invalid allowlist pattern, use an absolute path with at most one * per component"));
                }
            }
        }
        Ok(config)
    }

    /// Workspace comparisons have no verified author. Honor path exclusions
    /// even when they were configured for just one executable.
    pub fn excludes_unattributed(&self, resource: &str) -> bool {
        self.files.contains(resource)
            || self.agents.iter().any(|a| {
                a.paths
                    .iter()
                    .any(|pattern| matches_path(pattern, resource))
            })
    }

    pub fn excludes(&self, executable: &str, resource: &str) -> bool {
        if self.files.contains(resource) {
            return true;
        }
        if self.agents.is_empty() || !valid_path(resource) {
            return false;
        }
        let name = executable.rsplit('/').next().unwrap_or_default();
        self.agents.iter().any(|agent| {
            (agent.executable == name || agent.executable == executable)
                && agent
                    .paths
                    .iter()
                    .any(|pattern| matches_path(pattern, resource))
        })
    }
}
