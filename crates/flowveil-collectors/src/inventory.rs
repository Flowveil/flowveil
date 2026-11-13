// Licensed under the Apache License, Version 2.0.

use crate::CollectorError;
use flowveil_events::limits::{LimitError, DEFAULT_MAX_BYTES};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const DEFAULT_MAX_ENTRIES: usize = 20_000;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct InventoryLimits {
    pub max_entries: usize,
    pub max_bytes: usize,
}

impl Default for InventoryLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ENTRIES,
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Application {
    pub name: String,
    pub path: PathBuf,
    pub kind: String,
}

#[derive(Debug, Serialize)]
pub struct Inventory {
    pub applications: Vec<Application>,
    pub warnings: Vec<String>,
    pub entries_examined: usize,
}

pub fn default_roots() -> Vec<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    if cfg!(target_os = "macos") {
        let mut roots = vec!["/Applications".into(), "/System/Applications".into()];
        if let Some(home) = home {
            roots.push(home.join("Applications"));
        }
        return roots;
    }
    if cfg!(target_os = "linux") {
        let mut roots = vec![
            "/usr/share/applications".into(),
            "/usr/local/share/applications".into(),
        ];
        if let Some(data) = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
        {
            roots.push(data.join("applications"));
            return roots;
        }
        if let Some(home) = home {
            roots.push(home.join(".local/share/applications"));
        }
        return roots;
    }
    Vec::new()
}

pub fn inventory(roots: &[PathBuf]) -> Result<Inventory, CollectorError> {
    inventory_with_limits(roots, InventoryLimits::default())
}

pub fn inventory_with_limits(
    roots: &[PathBuf],
    limits: InventoryLimits,
) -> Result<Inventory, CollectorError> {
    if limits.max_entries == 0 || limits.max_bytes == 0 {
        return Err(CollectorError::Invalid(
            "inventory limits must be positive".into(),
        ));
    }
    let mut budget = Budget {
        limits,
        entries: 0,
        bytes: 0,
    };
    let mut applications = BTreeMap::new();
    let mut warnings = vec![String::from("Directory inventory only; presence does not imply trust or risk, and applications installed elsewhere may be absent.")];
    budget.retain(&warnings[0])?;
    for root in roots {
        budget.entry()?;
        let entries = match std::fs::read_dir(root) {
            Ok(entries) => entries,
            Err(error) => {
                let warning = format!("{}: {error}", root.display());
                budget.retain(&warning)?;
                warnings.push(warning);
                continue;
            }
        };
        for entry in entries {
            budget.entry()?;
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    let warning = format!("{}: {error}", root.display());
                    budget.retain(&warning)?;
                    warnings.push(warning);
                    continue;
                }
            };
            let path = entry.path();
            let kind = match path.extension().and_then(|value| value.to_str()) {
                Some("app") if path.is_dir() => "app",
                Some("desktop") if path.is_file() => "desktop",
                _ => continue,
            };
            let absolute = match std::path::absolute(&path) {
                Ok(path) => path,
                Err(error) => {
                    let warning = format!("{}: {error}", path.display());
                    budget.retain(&warning)?;
                    warnings.push(warning);
                    continue;
                }
            };
            if applications.contains_key(&absolute) {
                continue;
            }
            if absolute.to_str().is_none() {
                let warning = format!("{}: skipped non-UTF8 application path", path.display());
                budget.retain(&warning)?;
                warnings.push(warning);
                continue;
            }
            let application = Application {
                name: path
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                path: absolute,
                kind: kind.into(),
            };
            budget.retain(&application)?;
            applications.insert(application.path.clone(), application);
        }
    }
    let mut applications: Vec<_> = applications.into_values().collect();
    applications
        .sort_by(|a, b| (a.name.to_lowercase(), &a.path).cmp(&(b.name.to_lowercase(), &b.path)));
    Ok(Inventory {
        applications,
        warnings,
        entries_examined: budget.entries,
    })
}

struct Budget {
    limits: InventoryLimits,
    entries: usize,
    bytes: usize,
}

impl Budget {
    fn entry(&mut self) -> Result<(), LimitError> {
        if self.entries >= self.limits.max_entries {
            return Err(LimitError {
                kind: "inventory filesystem entries",
                limit: self.limits.max_entries,
            });
        }
        self.entries += 1;
        Ok(())
    }

    fn retain(&mut self, value: &impl Serialize) -> Result<(), CollectorError> {
        let bytes = serde_json::to_vec(value)
            .map_err(|error| {
                CollectorError::Invalid(format!("invalid inventory metadata: {error}"))
            })?
            .len();
        if bytes > self.limits.max_bytes - self.bytes {
            return Err(LimitError {
                kind: "inventory metadata bytes",
                limit: self.limits.max_bytes,
            }
            .into());
        }
        self.bytes += bytes;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventories_entries_without_executing_or_parsing_them() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("Example.desktop"), "Exec=never-run-this").unwrap();
        std::fs::create_dir(root.path().join("Example.app")).unwrap();
        std::fs::create_dir(root.path().join("Invalid.desktop")).unwrap();
        let result = inventory(&[
            root.path().into(),
            root.path().into(),
            root.path().join("missing"),
        ])
        .unwrap();
        assert_eq!(result.applications.len(), 2);
        assert_eq!(result.warnings.len(), 2);
    }

    #[test]
    fn bounds_all_examined_entries_and_retained_metadata_without_partial_results() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("Example.desktop"), "not parsed").unwrap();
        for index in 0..5 {
            std::fs::write(root.path().join(format!("ignored-{index}")), "not read").unwrap();
        }
        let roots = [root.path().into()];
        let result = inventory_with_limits(
            &roots,
            InventoryLimits {
                max_entries: 7,
                ..InventoryLimits::default()
            },
        )
        .unwrap();
        assert_eq!(result.entries_examined, 7);
        assert_eq!(result.applications.len(), 1);
        let error = inventory_with_limits(
            &roots,
            InventoryLimits {
                max_entries: 6,
                ..InventoryLimits::default()
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("filesystem entries"));

        let metadata_bytes = result
            .applications
            .iter()
            .map(|value| serde_json::to_vec(value).unwrap().len())
            .sum::<usize>()
            + result
                .warnings
                .iter()
                .map(|value| serde_json::to_vec(value).unwrap().len())
                .sum::<usize>();
        let repeated = [root.path().into(), root.path().into()];
        let result = inventory_with_limits(
            &repeated,
            InventoryLimits {
                max_entries: 14,
                max_bytes: metadata_bytes,
            },
        )
        .unwrap();
        assert_eq!(result.entries_examined, 14);
        assert_eq!(result.applications.len(), 1);
        let error = inventory_with_limits(
            &roots,
            InventoryLimits {
                max_entries: 7,
                max_bytes: metadata_bytes - 1,
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("metadata bytes"));

        let missing = [root.path().join("missing")];
        let result = inventory(&missing).unwrap();
        let warning_bytes = result
            .warnings
            .iter()
            .map(|value| serde_json::to_vec(value).unwrap().len())
            .sum::<usize>();
        let error = inventory_with_limits(
            &missing,
            InventoryLimits {
                max_entries: 1,
                max_bytes: warning_bytes - 1,
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("metadata bytes"));
    }

    // This fixture needs a filesystem that permits non-UTF8 filenames.
    // The macOS CI filesystem rejects creation with EILSEQ.
    #[cfg(target_os = "linux")]
    #[test]
    fn non_utf8_application_paths_are_disclosed_without_breaking_json_output() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let root = tempfile::tempdir().unwrap();
        let name = OsString::from_vec(b"invalid-\xff.desktop".to_vec());
        std::fs::write(root.path().join(name), "not read").unwrap();
        let result = inventory(&[root.path().into()]).unwrap();
        assert!(result.applications.is_empty());
        assert_eq!(result.entries_examined, 2);
        assert!(result
            .warnings
            .iter()
            .any(|warning| warning.contains("non-UTF8")));
        assert!(serde_json::to_vec(&result).is_ok());
    }
}
