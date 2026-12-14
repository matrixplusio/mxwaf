//! Reading rule files the way the Envoy module does, and listing the rules
//! they contain for whoever writes policies against them.
//!
//! Both the module and the inventory tool read rule files through
//! [`collect`], so the digest a configuration pins and the digest an
//! inventory names are the same.

use std::fmt::Write as _;
use std::path::Path;

use mxwaf_engine::{DataFile, Kind, RuleSet, SourceFile};

pub fn hex(digest: &[u8]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Whether `value` is a SHA-256 as `rules_sha256` and `openapi_sha256` take
/// it: 64 lower-case hex digits.
pub fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `text` with control characters written as `\u{..}`, so that what a
/// definition holds cannot start a line or a terminal sequence of its own
/// where diagnostics are shown.
pub fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// Reads an interface definition the way the module does: a regular file
/// (a link to one is followed, as a mounted ConfigMap is), at most
/// [`mxwaf_engine::context::MAX_DEFINITION_BYTES`], checked against
/// `expected` when given. Returns its bytes and SHA-256. The module and
/// `mxwaf-rules openapi` share this, so that what one accepts the other
/// does.
pub fn read_definition(path: &Path, expected: Option<&str>) -> Result<(Vec<u8>, String), String> {
    use mxwaf_engine::context::MAX_DEFINITION_BYTES;
    let shown = path.display();
    let failed = |error: std::io::Error| format!("`openapi` {shown}: {error}");
    // Looked at before opening, so that a FIFO does not block the open.
    if !std::fs::metadata(path).map_err(failed)?.is_file() {
        return Err(format!("`openapi` {shown} is not a regular file"));
    }
    let file = std::fs::File::open(path).map_err(failed)?;
    // A regular file only: a device or a pipe could be read without end.
    if !file.metadata().map_err(failed)?.is_file() {
        return Err(format!("`openapi` {shown} is not a regular file"));
    }
    // Read at most one byte past the limit, whatever the file grows to.
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(file, MAX_DEFINITION_BYTES as u64 + 1),
        &mut bytes,
    )
    .map_err(failed)?;
    if bytes.len() > MAX_DEFINITION_BYTES {
        return Err(format!(
            "`openapi` {shown} is larger than {MAX_DEFINITION_BYTES} bytes"
        ));
    }
    let digest = sha256_hex(&bytes);
    if let Some(expected) = expected {
        if expected != digest {
            return Err(format!(
                "`openapi` {shown} has SHA-256 {digest}, not the {expected} given"
            ));
        }
    }
    Ok((bytes, digest))
}

/// The SHA-256 of `bytes`, in lower-case hex, as `rules_sha256` takes it.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(Sha256::digest(bytes).as_slice())
}

/// The files of one `rules` entry: the file itself, or every `.conf` and
/// `.data` file directly inside a directory, in name order. Rule files are
/// added to `sources` and data files to `data`, as (name, content). Returns
/// its SHA-256 in lower-case hex: of the file's bytes; for a directory, of
/// one line per file it takes, in name order, each the file name, a NUL, the
/// file's own SHA-256 in lower-case hex and a line feed.
///
/// # Errors
///
/// A path that cannot be read, a rule file that is not UTF-8, a file name
/// that is not UTF-8, or a directory without rule files.
pub fn collect_entry(
    path: &Path,
    sources: &mut Vec<(String, String)>,
    data: &mut Vec<(String, Vec<u8>)>,
) -> Result<(String, Entry), String> {
    use sha2::{Digest, Sha256};
    let describe = |error: std::io::Error| format!("{}: {error}", path.display());
    let name_of = |path: &Path| {
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    let rule_text = |path: &Path| -> Result<(String, String), String> {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let digest = hex(Sha256::digest(&bytes).as_slice());
        let text =
            String::from_utf8(bytes).map_err(|_| format!("{}: not UTF-8", path.display()))?;
        Ok((text, digest))
    };
    if !std::fs::metadata(path).map_err(describe)?.is_dir() {
        let (text, digest) = rule_text(path)?;
        sources.push((name_of(path), text));
        return Ok((digest, Entry::File));
    }
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(path).map_err(describe)? {
        entries.push(entry.map_err(describe)?.path());
    }
    entries.sort();
    let before = sources.len();
    let mut listing = Vec::new();
    for entry in entries {
        let Some(name) = entry.file_name().and_then(|name| name.to_str()) else {
            // A name that is not UTF-8 would be listed differently by each
            // side that computes the digest.
            return Err(format!(
                "{}: a file name there is not UTF-8",
                path.display()
            ));
        };
        // Hidden entries are not rule files. A Kubernetes ConfigMap volume
        // keeps its real files under `..data` and a dated directory beside
        // them, which would otherwise read as a data file.
        if name.starts_with('.') {
            continue;
        }
        let name = name.to_string();
        let taken = matches!(
            entry.extension().and_then(|ext| ext.to_str()),
            Some("conf" | "data")
        );
        if taken && !std::fs::metadata(&entry).map_err(describe)?.is_file() {
            return Err(format!("{}: not a regular file", entry.display()));
        }
        let digest = match entry.extension().and_then(|ext| ext.to_str()) {
            Some("conf") => {
                let (text, digest) = rule_text(&entry)?;
                sources.push((name.clone(), text));
                digest
            }
            Some("data") => {
                let content =
                    std::fs::read(&entry).map_err(|e| format!("{}: {e}", entry.display()))?;
                let digest = hex(Sha256::digest(&content).as_slice());
                data.push((name.clone(), content));
                digest
            }
            _ => continue,
        };
        listing.extend_from_slice(name.as_bytes());
        listing.push(0);
        listing.extend_from_slice(digest.as_bytes());
        listing.push(b'\n');
    }
    if sources.len() == before {
        // An empty or mistyped directory must not load as "no rules".
        return Err(format!("{}: no `.conf` files", path.display()));
    }
    Ok((hex(Sha256::digest(&listing).as_slice()), Entry::Directory))
}

/// What a `rules` entry is. A file whose bytes are a directory's listing has
/// that directory's digest, so whoever compares digests across loads must
/// compare this as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    File,
    Directory,
}

/// [`collect_entry`], for whoever needs only the digest.
///
/// # Errors
///
/// As [`collect_entry`].
pub fn collect(
    path: &Path,
    sources: &mut Vec<(String, String)>,
    data: &mut Vec<(String, Vec<u8>)>,
) -> Result<String, String> {
    collect_entry(path, sources, data).map(|(digest, _)| digest)
}

/// Version of the inventory format.
pub const INVENTORY_VERSION: u32 = 1;

/// A JSON string in plain ASCII: everything outside printable ASCII, the
/// quote and the backslash written as `\uXXXX` escapes of its UTF-16 code
/// units, so that a JSON parser reads back the text of the rule files.
fn string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        if (' '..='~').contains(&c) && c != '"' && c != '\\' {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    out.push('"');
}

fn kinds(out: &mut String, kinds: &[Kind]) {
    out.push('[');
    for (index, kind) in kinds.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        string(out, kind.name());
    }
    out.push(']');
}

/// The inventory of the rule files at `paths`, in the order a configuration
/// lists them: JSON, one line per rule, rules in id order, so that the same
/// files always give the same bytes.
///
/// # Errors
///
/// What [`collect`] reports, and rule files that do not load.
pub fn inventory(paths: &[&Path]) -> Result<String, Vec<String>> {
    let mut sources = Vec::new();
    let mut data = Vec::new();
    let mut digests = Vec::new();
    let mut errors = Vec::new();
    for path in paths {
        match collect(path, &mut sources, &mut data) {
            Ok(digest) => digests.push((path.display().to_string(), digest)),
            Err(error) => errors.push(error),
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let source_files: Vec<SourceFile> = sources
        .iter()
        .map(|(name, text)| SourceFile { name, text })
        .collect();
    let data_files: Vec<DataFile> = data
        .iter()
        .map(|(name, content)| DataFile { name, content })
        .collect();
    let rules = RuleSet::compile(&source_files, &data_files)
        .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>())?;

    let mut out = String::new();
    let _ = write!(out, "{{\"version\":{INVENTORY_VERSION},\n\"sources\":[");
    for (index, (path, digest)) in digests.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str("\n{\"path\":");
        string(&mut out, path);
        out.push_str(",\"sha256\":");
        string(&mut out, digest);
        out.push('}');
    }
    out.push_str("],\n\"rules\":[");
    let mut listed = rules.inventory();
    // Ids are unique: the rule set refuses to load a repeated one.
    listed.sort_by_key(|rule| rule.id);
    for (index, rule) in listed.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "\n{{\"id\":{},\"phase\":{},\"tags\":[",
            rule.id, rule.phase
        );
        for (at, tag) in rule.tags.iter().enumerate() {
            if at > 0 {
                out.push(',');
            }
            string(&mut out, tag);
        }
        out.push_str("],\"severity\":");
        match rule.severity {
            Some(severity) => {
                let _ = write!(out, "{severity}");
            }
            None => out.push_str("null"),
        }
        // A rule the files remove does not run: it blocks, steers, releases
        // and agrees with nothing.
        let runs = !rule.removed;
        let _ = write!(
            out,
            ",\"blocks\":{},\"control\":{},\"steers\":{},\"removed\":{},\"releases\":",
            runs && rule.blocks,
            runs && rule.control,
            runs && rule.steers,
            rule.removed
        );
        let released = if runs {
            mxwaf_engine::released_by(&rule.tags)
        } else {
            Vec::new()
        };
        kinds(&mut out, &released);
        out.push_str(",\"agrees\":");
        // As the decision layer takes them: a rule that logs, in a request
        // phase (the logging phase runs after the response).
        let agrees = if runs && rule.logs && rule.phase != 5 {
            mxwaf_engine::agreeing_with(&rule.tags)
        } else {
            Vec::new()
        };
        kinds(&mut out, &agrees);
        out.push('}');
    }
    out.push_str("],\n\"not_running\":[");
    let mut unsupported: Vec<_> = rules.report().unsupported.iter().collect();
    unsupported.sort_by_key(|rule| rule.id);
    for (index, rule) in unsupported.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let _ = write!(out, "\n{{\"id\":{},\"reason\":", rule.id);
        string(&mut out, &rule.reasons.join("; "));
        out.push('}');
    }
    out.push_str("]}\n");
    Ok(out)
}
