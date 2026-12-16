// Licensed under the Apache License, Version 2.0.

use crate::Result;
use chrono::{DateTime, Utc};
use flowveil_detection::AuditResult;
use flowveil_events::SecurityEvent;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{self, BufWriter, Write};
use std::path::Path;

pub const DEFAULT_MAX_REPORT_BYTES: usize = 32 * 1024 * 1024;
const PAGE: &str = include_str!("report/page.html");
const STYLE: &str = include_str!("report/style.css");
const SCRIPT: &str = include_str!("report/view.js");

#[derive(Serialize)]
pub struct Evidence<'a> {
    pub format_version: &'static str,
    pub generated_at: DateTime<Utc>,
    pub events_examined: usize,
    pub policy: Value,
    pub coverage: Value,
    #[serde(flatten)]
    pub audit: &'a AuditResult<'a>,
    pub events: &'a [SecurityEvent],
}

pub fn write(path: &Path, evidence: &Evidence<'_>, max_bytes: usize) -> Result<usize> {
    if max_bytes == 0 {
        return Err("--max-report-bytes must be positive".into());
    }
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = tempfile::Builder::new()
        .prefix(".flowveil-report-")
        .rand_bytes(16)
        .tempfile_in(parent)?;
    let written = render(
        temporary.as_file_mut(),
        evidence,
        max_bytes,
        PAGE,
        STYLE,
        SCRIPT,
    )?;
    temporary.as_file().sync_all()?;
    temporary
        .persist_noclobber(path)
        .map_err(|error| error.error)?;
    Ok(written)
}

pub(super) fn render(
    writer: impl Write,
    evidence: &impl Serialize,
    max_bytes: usize,
    page: &str,
    style: &str,
    script: &str,
) -> Result<usize> {
    // Normalize source line endings so HTML parsing cannot change the content
    // covered by a CSP hash on a checkout that uses CRLF.
    let style = style.replace("\r\n", "\n");
    let script = script.replace("\r\n", "\n");
    let page = page
        .replace("{{activity}}", include_str!("report/activity.svg"))
        .replace("{{style_hash}}", &source_hash(&style))
        .replace("{{script_hash}}", &source_hash(&script));
    let written;
    {
        let mut output = Bounded {
            inner: BufWriter::new(writer),
            bytes: 0,
            max_bytes,
        };
        output.write_all(page.as_bytes())?;
        writeln!(output, "<style>{style}</style>")?;
        write!(
            output,
            "<script id=\"evidence-data\" type=\"application/json\">"
        )?;
        serde_json::to_writer(HtmlJson(&mut output), evidence)?;
        write!(
            output,
            "</script>\n<script>{script}</script>\n</body></html>\n"
        )?;
        output.flush()?;
        written = output.bytes;
    }
    Ok(written)
}

// CSP hashes use standard base64. Only a fixed 32-byte SHA-256 digest is encoded.
fn source_hash(source: &str) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let digest = Sha256::digest(source.as_bytes());
    let mut encoded = String::from("sha256-");
    for chunk in digest.chunks(3) {
        let first = chunk[0] as usize;
        let second = chunk.get(1).copied().unwrap_or(0) as usize;
        let third = chunk.get(2).copied().unwrap_or(0) as usize;
        encoded.push(ALPHABET[first >> 2] as char);
        encoded.push(ALPHABET[((first & 3) << 4) | (second >> 4)] as char);
        if chunk.len() < 2 {
            encoded.push_str("==");
            continue;
        }
        encoded.push(ALPHABET[((second & 15) << 2) | (third >> 6)] as char);
        if chunk.len() < 3 {
            encoded.push('=');
            continue;
        }
        encoded.push(ALPHABET[third & 63] as char);
    }
    encoded
}

struct Bounded<W> {
    inner: W,
    bytes: usize,
    max_bytes: usize,
}

impl<W: Write> Write for Bounded<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.max_bytes - self.bytes {
            return Err(io::Error::other("HTML output limit exceeded; increase --max-report-bytes or narrow the explicit input scope"));
        }
        let amount = self.inner.write(bytes)?;
        self.bytes += amount;
        Ok(amount)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// JSON in an HTML script element must not contain literal '<', even when its
/// MIME type is application/json. Escape delimiters while streaming so data
/// cannot terminate its element and become executable markup.
struct HtmlJson<W>(W);
impl<W: Write> Write for HtmlJson<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut start = 0;
        for (index, byte) in bytes.iter().enumerate() {
            let escaped: &[u8] = match byte {
                b'<' => b"\\u003c",
                b'>' => b"\\u003e",
                b'&' => b"\\u0026",
                _ => continue,
            };
            self.0.write_all(&bytes[start..index])?;
            self.0.write_all(escaped)?;
            start = index + 1;
        }
        self.0.write_all(&bytes[start..])?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
