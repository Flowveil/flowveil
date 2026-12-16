// Licensed under the Apache License, Version 2.0.

use crate::{Format, Result};
use flowveil_events::limits::InputLimits;
use std::ffi::OsString;
use std::path::PathBuf;

pub struct Options {
    pub allowlist: flowveil_collectors::allowlist::FileAllowlist,
    pub output: PathBuf,
    pub duration: u64,
    pub max_tasks: u16,
    pub format: Format,
    pub command: Vec<OsString>,
}

#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    any(target_env = "gnu", target_env = "musl")
)))]
pub fn run(options: Options, limits: InputLimits) -> Result<()> {
    let Options {
        allowlist,
        output,
        duration,
        max_tasks,
        format,
        command,
    } = options;
    let _ = (
        allowlist, output, duration, max_tasks, format, command, limits,
    );
    Err("command capture currently requires Linux x86_64 (GNU or musl), kernel 5.6+ and pidfd_getfd permission; imported recordings can be read on this platform".into())
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    any(target_env = "gnu", target_env = "musl")
))]
pub use native::run;

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    any(target_env = "gnu", target_env = "musl")
))]
mod native {
    use super::*;
    use flowveil_collectors::{
        linux::{CommandCaptureOptions, CommandCollector},
        recording::{
            command_limitations, RecordingLimits, RecordingManifest, EVENTS_FILE, MANIFEST_FILE,
        },
        Collector,
    };
    use flowveil_events::limits::InputBudget;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::ffi::CString;
    use std::fs::{File, OpenOptions, Permissions};
    use std::io::{self, BufWriter, Write};
    use std::os::unix::{
        ffi::OsStrExt,
        fs::{OpenOptionsExt, PermissionsExt},
    };
    use std::path::Path;
    use std::sync::{atomic::AtomicBool, Arc};
    use std::time::Duration;

    pub fn run(options: Options, limits: InputLimits) -> Result<()> {
        // Check the destination before launching user code. The atomic rename
        // below also rejects a destination created while capture was running.
        match std::fs::symlink_metadata(&options.output) {
            Ok(_) => return Err("capture output already exists; choose a new directory".into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        if options.output.file_name().is_none() {
            return Err("capture output must name a new directory".into());
        }
        let parent = options
            .output
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let temporary = tempfile::Builder::new()
            .prefix(".flowveil-")
            .rand_bytes(16)
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(parent)?;
        let session_id = format!(
            "capture-{}",
            temporary
                .path()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .trim_start_matches(".flowveil-")
        );
        let mut events = private_file(&temporary.path().join(EVENTS_FILE))?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let _signals = Signals::install(cancelled.clone())?;
        let mut collector = CommandCollector::spawn_with_allowlist(
            CommandCaptureOptions {
                command: options.command,
                session_id,
                duration: Duration::from_secs(options.duration),
                max_tasks: options.max_tasks.into(),
                cancelled,
            },
            options.allowlist,
        )?;
        let mut budget = InputBudget::new(limits);
        let mut digest = Sha256::new();
        let mut bytes = 0_u64;
        let mut count = 0_u64;
        {
            let mut writer = BufWriter::new(&mut events);
            while let Some(event) = collector.next_event()? {
                event.validate()?;
                let encoded = serde_json::to_vec(&event)?;
                budget.add_bytes(encoded.len() + 1)?;
                budget.add_record(encoded.len() + 1)?;
                writer.write_all(&encoded)?;
                writer.write_all(b"\n")?;
                digest.update(&encoded);
                digest.update(b"\n");
                bytes += encoded.len() as u64 + 1;
                count += 1;
            }
            writer.flush()?;
        }
        events.sync_all()?;
        if count != collector.summary().events_emitted {
            return Err("collector count differs from written observations".into());
        }
        let manifest = RecordingManifest {
            format_version: "1.0".into(),
            scope: "command_and_descendants".into(),
            capture: collector.summary().clone(),
            limits: RecordingLimits {
                duration_seconds: options.duration,
                max_tasks: options.max_tasks.into(),
                events: limits,
            },
            event_bytes: bytes,
            event_sha256: format!("{:x}", digest.finalize()),
        };
        manifest.validate()?;
        let mut summary = private_file(&temporary.path().join(MANIFEST_FILE))?;
        serde_json::to_writer_pretty(&mut summary, &manifest)?;
        summary.write_all(b"\n")?;
        summary.sync_all()?;
        File::open(temporary.path())?.sync_all()?;
        publish(temporary.path(), &options.output)?;
        File::open(parent)?.sync_all().map_err(|error| {
            format!(
                "recording saved to {}, but syncing its parent directory failed: {error}",
                options.output.display()
            )
        })?;
        if matches!(options.format, Format::Json) {
            return crate::print_json(&json!({
                "output": options.output, "recording": manifest,
                "limitations": command_limitations(),
            }));
        }
        crate::display::line(format_args!(
            "Recorded {count} event(s) in {}.",
            crate::display::visible(options.output.display())
        ))?;
        crate::display::line(format_args!(
            "Capture ended: {:?}; root exit code: {:?}; signal: {:?}; metadata omissions: {}; allowlisted file events: {}.",
            manifest.capture.stop_reason,
            manifest.capture.root_exit_code,
            manifest.capture.root_exit_signal,
            manifest.capture.metadata_failures, manifest.capture.excluded_file_events
        ))?;
        if let Some(argument) = options
            .output
            .to_str()
            .and_then(crate::display::shell_argument)
        {
            crate::display::line(format_args!(
                "Inspect with: flowveil audit --capture {argument} --sensitive-path /absolute/path"
            ))?;
        } else {
            crate::display::line(format_args!("Inspect the saved directory with audit --capture and an explicit --sensitive-path; displayed controls are escaped."))?;
        }
        Ok(())
    }

    fn private_file(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }

    fn publish(source: &Path, destination: &Path) -> io::Result<()> {
        let source = CString::new(source.as_os_str().as_bytes())?;
        let destination = CString::new(destination.as_os_str().as_bytes())?;
        // SAFETY: both paths are NUL-terminated and live for the syscall. The
        // atomic no-replace flag prevents overwriting files, directories or links.
        let result = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                source.as_ptr(),
                libc::AT_FDCWD,
                destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    struct Signals(Vec<signal_hook::SigId>);
    impl Signals {
        fn install(cancelled: Arc<AtomicBool>) -> io::Result<Self> {
            let mut signals = Self(Vec::new());
            for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                signals
                    .0
                    .push(signal_hook::flag::register(signal, cancelled.clone())?);
            }
            Ok(signals)
        }
    }
    impl Drop for Signals {
        fn drop(&mut self) {
            for signal in self.0.drain(..) {
                signal_hook::low_level::unregister(signal);
            }
        }
    }
}
