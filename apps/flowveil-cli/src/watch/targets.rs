// Licensed under the Apache License, Version 2.0.

use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

// A release link may select one version component, never another installation,
// another program in the same installation, or an arbitrary symlink destination.
fn release(path: &Path) -> Option<(&Path, &Path, &Path)> {
    let dir = path
        .ancestors()
        .find(|p| p.parent().is_some_and(|p| p.ends_with("releases")))?;
    let suffix = path.strip_prefix(dir).ok()?;
    if suffix.as_os_str().is_empty() {
        return None;
    }
    Some((dir.parent()?, Path::new(dir.file_name()?), suffix))
}

fn current_release(path: &Path) -> Option<PathBuf> {
    let (base, _, suffix) = release(path)?;
    let link = base.parent()?.join("current");
    if !link.is_symlink() {
        return None;
    }
    let dir = link.canonicalize().ok()?;
    if dir.parent()? != base {
        return None;
    }
    let next = dir.join(suffix);
    if next.canonicalize().ok()? != next
        || !next.is_file()
        || next.metadata().ok()?.permissions().mode() & 0o111 == 0
        || next == std::env::current_exe().ok()?
    {
        return None;
    }
    Some(next)
}

#[derive(Serialize)]
pub(super) struct Status {
    name: String,
    pub active: bool,
    pub issue: Option<&'static str>,
    following: bool,
    version: Option<String>,
}

impl Status {
    pub fn warning(&self) -> bool {
        !matches!(
            self.issue,
            None | Some("Waiting for launch" | "No longer running")
        )
    }
}

#[derive(Default)]
pub(super) struct Selection {
    pub paths: BTreeSet<String>,
    pub status: Vec<Status>,
}

impl Selection {
    pub fn resolve(
        &self,
        configured: &BTreeSet<String>,
        follow: bool,
        processes: &Processes,
    ) -> Self {
        let running: BTreeSet<_> = processes.values().map(|p| p.executable.as_str()).collect();
        let mut next = Self {
            paths: configured.clone(),
            status: Vec::new(),
        };
        for (i, target) in configured.iter().enumerate() {
            let path = Path::new(target);
            let mut active = running.contains(target.as_str());
            let mut issue = None;
            let mut following = false;
            let mut version = None;
            if let Some((base, original, suffix)) = release(path) {
                let candidate = current_release(path);
                let resolved = candidate.as_deref().and_then(Path::to_str);
                if follow {
                    if let Some(new) = resolved {
                        following = true;
                        next.paths.insert(new.to_owned());
                        active |= running.contains(new);
                    } else {
                        issue = Some("Release link unavailable");
                    }
                    // Keep a previously selected release while it is running,
                    // including during a brief gap in the current link.
                    for prev in self.paths.difference(configured) {
                        if running.contains(prev.as_str())
                            && release(Path::new(prev))
                                .is_some_and(|(b, _, s)| b == base && s == suffix)
                        {
                            next.paths.insert(prev.clone());
                            active = true;
                        }
                    }
                } else if resolved.is_some_and(|s| !configured.contains(s)) {
                    issue = Some("Release changed");
                }
                let selected = if following {
                    candidate
                        .as_deref()
                        .and_then(release)
                        .map(|v| v.1)
                        .unwrap_or(original)
                } else {
                    original
                };
                version = selected.to_str().map(|s| s.chars().take(64).collect());
            }
            if !active && issue.is_none() && !following && !path.is_file() {
                issue = Some("Executable unavailable");
            }
            if !active && issue.is_none() {
                issue = Some(
                    if self
                        .status
                        .get(i)
                        .is_some_and(|s| s.active || s.issue == Some("No longer running"))
                    {
                        "No longer running"
                    } else {
                        "Waiting for launch"
                    },
                );
            }
            let name = application::label(target)
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    format!("{} #{}", target.rsplit('/').next().unwrap_or(target), i + 1)
                });
            next.status.push(Status {
                name,
                active,
                issue,
                following,
                version,
            });
        }
        next
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn follows_only_the_same_installation_and_reports_missed_updates() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let executable = |v: &str| {
            let p = root.join(v).join("bin/agent");
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
            p.to_str().unwrap().to_owned()
        };
        let old = executable("releases/v1");
        let new = executable("releases/v2");
        let other = executable("different/releases/v2");
        let link = root.join("current");
        symlink("releases/v2", &link).unwrap();
        let configured = BTreeSet::from([old.clone()]);
        let process = |path: &str| Process {
            executable: path.into(),
            parent: 1,
            started: "now".into(),
        };
        let running = Processes::from([(2, process(&new)), (3, process(&other))]);
        let pinned = Selection::default().resolve(&configured, false, &running);
        assert_eq!(pinned.status[0].issue, Some("Release changed"));
        assert!(!pinned.status[0].active);
        assert_eq!(pinned.paths, configured);
        let follow = pinned.resolve(&configured, true, &running);
        assert_eq!(follow.paths, BTreeSet::from([old, new]));
        assert_eq!(follow.status[0].version.as_deref(), Some("v2"));
        assert!(follow.status[0].active);
        assert_eq!(
            follow.resolve(&configured, true, &Processes::new()).status[0].issue,
            Some("No longer running")
        );
        std::fs::remove_file(&link).unwrap();
        symlink("different/releases/v2", &link).unwrap();
        let rejected = follow.resolve(&configured, true, &running);
        assert_eq!(rejected.status[0].issue, Some("Release link unavailable"));
        assert!(!rejected.paths.contains(&other));
    }
}
