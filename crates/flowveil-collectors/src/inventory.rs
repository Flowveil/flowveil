// Licensed under the Apache License, Version 2.0.

use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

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

pub fn inventory(roots: &[PathBuf]) -> Inventory {
    let mut applications = BTreeMap::new();
    let mut warnings = vec!["Directory inventory only; presence does not imply trust or risk, and applications installed elsewhere may be absent.".into()];
    for root in roots {
        let entries = match std::fs::read_dir(root) {
            Ok(entries) => entries,
            Err(error) => {
                warnings.push(format!("{}: {error}", root.display()));
                continue;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    warnings.push(format!("{}: {error}", root.display()));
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
                    warnings.push(format!("{}: {error}", path.display()));
                    continue;
                }
            };
            applications.insert(
                absolute.clone(),
                Application {
                    name: path
                        .file_stem()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned(),
                    path: absolute,
                    kind: kind.into(),
                },
            );
        }
    }
    let mut applications: Vec<_> = applications.into_values().collect();
    applications
        .sort_by(|a, b| (a.name.to_lowercase(), &a.path).cmp(&(b.name.to_lowercase(), &b.path)));
    Inventory {
        applications,
        warnings,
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
        ]);
        assert_eq!(result.applications.len(), 2);
        assert_eq!(result.warnings.len(), 2);
    }
}
