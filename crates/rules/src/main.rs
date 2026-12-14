//! `mxwaf-rules inventory <path>...`: the inventory of the rule files at the
//! paths, in the order a configuration lists them, as JSON on stdout.
//!
//! `mxwaf-rules openapi <file> [<base>] [--sha256 <digest>]`: whether the
//! module would load the interface definition, read and compiled as it
//! does. Exit 0 when it would, with what it holds that is not checked on
//! stdout, one `not checked: ` line each, as the module logs them; 1 when
//! it would not, with why on stderr; 2 on a usage error; 3 when the output
//! could not be written. A gateway refuses a whole update over one
//! definition it cannot load, so a control plane runs this before sending
//! one, and sends nothing on any exit but 0.

use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;

/// The output could not be written: not a judgement of the definition.
const OUTPUT_FAILED: u8 = 3;

const USAGE: &str = "usage: mxwaf-rules inventory <rule path>...\n       mxwaf-rules openapi <file> [<base>] [--sha256 <digest>]";

fn main() -> ExitCode {
    // Not UTF-8: no configuration could hold it.
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect::<Result<Vec<String>, _>>()
    else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match args.split_first() {
        Some((command, paths)) if command == "inventory" && !paths.is_empty() => inventory(paths),
        Some((command, rest)) if command == "openapi" => openapi(rest),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn inventory(paths: &[String]) -> ExitCode {
    let paths: Vec<&Path> = paths.iter().map(Path::new).collect();
    match mxwaf_rules::inventory(&paths) {
        Ok(json) => {
            // A short write must fail the build that redirects this to a
            // file, not leave half an inventory.
            let mut stdout = std::io::stdout().lock();
            match stdout
                .write_all(json.as_bytes())
                .and_then(|()| stdout.flush())
            {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("writing the inventory: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(errors) => {
            for error in errors {
                eprintln!("{error}");
            }
            ExitCode::FAILURE
        }
    }
}

fn openapi(args: &[String]) -> ExitCode {
    let mut positional = Vec::new();
    let mut expected = None;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if arg == "--sha256" {
            let (Some(digest), None) = (rest.next(), expected) else {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            };
            if !mxwaf_rules::is_sha256(digest) {
                eprintln!(
                    "`openapi_sha256` is 64 lower-case hex digits, got `{}`",
                    mxwaf_rules::escaped(digest)
                );
                return ExitCode::FAILURE;
            }
            expected = Some(digest.as_str());
        } else if arg.starts_with("--") {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        } else {
            positional.push(arg.as_str());
        }
    }
    let (path, base) = match positional.as_slice() {
        [path] => (*path, ""),
        [path, base] => (*path, *base),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    // As a route's text could hold them: printable ASCII, nothing around
    // them (the module trims a value), the path absolute. A preflight that
    // passed what the module then refuses would hold up a whole update.
    for (name, value) in [("openapi", path), ("openapi_base", base)] {
        // A route's text is printable ASCII and tabs, at most 64 KiB.
        let printable = value
            .bytes()
            .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b));
        if !printable || value.trim() != value || value.len() > 64 << 10 {
            eprintln!(
                "`{name}` is printable ASCII with nothing around it, got `{}`",
                mxwaf_rules::escaped(value)
            );
            return ExitCode::FAILURE;
        }
    }
    if !path.starts_with('/') {
        eprintln!("`openapi` is an absolute path, got `{path}`");
        return ExitCode::FAILURE;
    }
    // Not being able to reach it says nothing of what it holds: 2, not 1.
    // metadata, not open: opening a FIFO blocks until a writer comes.
    if let Err(error) = std::fs::metadata(path) {
        eprintln!("`openapi` {path}: {error}");
        return ExitCode::from(2);
    }
    let definition =
        mxwaf_rules::read_definition(Path::new(path), expected).and_then(|(bytes, _)| {
            mxwaf_engine::context::Definition::compile(&bytes, base)
                .map_err(|error| format!("`openapi` {path}: {error}"))
        });
    match definition {
        Ok(definition) => {
            let mut stdout = std::io::stdout().lock();
            let written = definition
                .diagnostics()
                .iter()
                .try_for_each(|note| {
                    writeln!(stdout, "not checked: {}", mxwaf_rules::escaped(note))
                })
                .and_then(|()| stdout.flush());
            match written {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("writing the diagnostics: {error}");
                    ExitCode::from(OUTPUT_FAILED)
                }
            }
        }
        Err(error) => {
            eprintln!("{}", mxwaf_rules::escaped(&error));
            ExitCode::FAILURE
        }
    }
}
