//! Path traversal and file inclusion.
//!
//! A value is read the way a file system would: either separator, empty and
//! `.` segments dropped, `..` climbing one level. What matters is whether the
//! path climbs above where it starts, whether it names a file that no request
//! has any business naming, and whether it is a stream wrapper that makes a
//! file function fetch or execute something.

/// Files and directories that no request has any business naming, and
/// whether naming one by its absolute path is enough to be certain: a path
/// that climbs to any of them is, but a support ticket or an admin form may
/// well quote `C:\Windows\System32\drivers\etc\hosts` or `~/.ssh`.
/// Compared on whole segments, in lower case, after normalisation.
const SENSITIVE: &[(&[&str], bool)] = &[
    (&["etc", "passwd"], true),
    (&["etc", "shadow"], true),
    (&["etc", "group"], false),
    (&["etc", "hosts"], false),
    (&["etc", "issue"], false),
    (&["proc", "self"], true),
    (&["proc", "version"], false),
    (&["windows", "win.ini"], true),
    (&["windows", "system32"], false),
    (&["winnt", "win.ini"], true),
    (&["boot.ini"], true),
    (&["web-inf", "web.xml"], false),
    (&["meta-inf", "manifest.mf"], false),
    (&[".ssh"], false),
    (&[".git", "config"], false),
    (&[".aws", "credentials"], false),
    (&[".htaccess"], false),
    (&[".htpasswd"], false),
];

/// Stream wrappers and schemes that file functions in common languages
/// accept, and that read, fetch or run something instead of a local file.
/// `data:` is handled apart: it is also how pages inline an image.
const WRAPPERS: &[&str] = &[
    "php://",
    "file://",
    "expect://",
    "phar://",
    "zip://",
    "data://",
    "glob://",
    "jar:",
    "netdoc:",
    "gopher://",
    "dict://",
];

/// `data:` followed by a media type (`data:image/png;base64,…`): a data URL.
/// An avatar or an image in rich text is sent like this, so it is never
/// certain on its own; `data:` followed by anything else is ordinary text.
fn data_url(value: &[u8]) -> bool {
    let Some(rest) = value.strip_prefix(b"data:") else {
        return false;
    };
    let token = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.');
    let kind = rest.iter().take_while(|b| token(b)).count();
    let Some(rest) = rest[kind..].strip_prefix(b"/") else {
        return false;
    };
    let subtype = rest.iter().take_while(|b| token(b)).count();
    kind > 0 && subtype > 0 && matches!(rest.get(subtype), Some(b';' | b','))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PathFinding {
    /// The path climbs `climbs` levels above where it starts, and maybe
    /// reaches a sensitive file.
    Traversal {
        climbs: usize,
        target: Option<String>,
    },
    /// The path is absolute and names a sensitive file.
    Sensitive { target: String, certain: bool },
    /// A wrapper that makes a file function do something else.
    Wrapper { scheme: &'static str },
    /// A data URL.
    DataUrl,
}

impl PathFinding {
    /// Strong enough to stand on its own. Climbing alone is not: build
    /// settings and content systems use `../../../assets/logo.png`.
    pub(crate) fn certain(&self) -> bool {
        match self {
            Self::Traversal { target, .. } => target.is_some(),
            Self::Sensitive { certain, .. } => *certain,
            Self::Wrapper { .. } => true,
            Self::DataUrl => false,
        }
    }
}

fn segments(value: &[u8]) -> Vec<String> {
    value
        .split(|&b| b == b'/' || b == b'\\')
        .filter(|segment| !segment.is_empty() && *segment != b".")
        .map(|segment| String::from_utf8_lossy(segment).to_ascii_lowercase())
        .collect()
}

/// The first sensitive name in `path`, and whether its absolute path alone
/// is certain. A certain entry is preferred when there are several.
fn sensitive(path: &[String]) -> Option<(String, bool)> {
    let named = |wanted: &[&str]| {
        path.windows(wanted.len())
            .any(|window| window.iter().zip(wanted.iter()).all(|(a, b)| a == b))
    };
    let mut found = SENSITIVE.iter().filter(|(wanted, _)| named(wanted));
    let first = found.next()?;
    let pick = if first.1 {
        first
    } else {
        found.find(|(_, certain)| *certain).unwrap_or(first)
    };
    Some((pick.0.join("/"), pick.1))
}

/// What, if anything, `value` does as a path.
pub(crate) fn analyze(value: &[u8]) -> Option<PathFinding> {
    let lower = value.to_ascii_lowercase();
    let start = lower.trim_ascii_start();
    if let Some(scheme) = WRAPPERS
        .iter()
        .find(|scheme| start.starts_with(scheme.as_bytes()))
    {
        return Some(PathFinding::Wrapper { scheme });
    }
    if data_url(start) {
        return Some(PathFinding::DataUrl);
    }
    // A NUL ends the path for the file system but not for the check that
    // ran before it (`../../etc/passwd%00.png`).
    let value = value.split(|&b| b == 0).next().unwrap_or_default();
    if !value.contains(&b'/') && !value.contains(&b'\\') {
        return None;
    }
    let mut depth: isize = 0;
    let mut lowest: isize = 0;
    let mut kept: Vec<String> = Vec::new();
    for segment in segments(value) {
        if segment == ".." {
            depth -= 1;
            lowest = lowest.min(depth);
            kept.pop();
        } else {
            depth += 1;
            kept.push(segment);
        }
    }
    let target = sensitive(&kept);
    let climbs = lowest.unsigned_abs();
    if climbs > 0 {
        return Some(PathFinding::Traversal {
            climbs,
            target: target.map(|(target, _)| target),
        });
    }
    let absolute = matches!(value.first(), Some(b'/' | b'\\'))
        || (value.len() > 2 && value[0].is_ascii_alphabetic() && value[1] == b':');
    match target {
        Some((target, certain)) if absolute => Some(PathFinding::Sensitive { target, certain }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(value: &str) -> Option<PathFinding> {
        analyze(value.as_bytes())
    }

    #[test]
    fn climbing_above_the_start_is_traversal() {
        assert_eq!(
            found("../../../etc/passwd"),
            Some(PathFinding::Traversal {
                climbs: 3,
                target: Some("etc/passwd".to_string())
            })
        );
        assert_eq!(
            found("..\\..\\windows\\win.ini"),
            Some(PathFinding::Traversal {
                climbs: 2,
                target: Some("windows/win.ini".to_string())
            })
        );
        // Padding with `.` and doubled separators changes nothing.
        assert!(found("./..//./../etc//passwd").is_some_and(|f| f.certain()));
        // Climbing back down first: still above the start at its lowest.
        assert!(found("a/../../b").is_some());
        // A NUL cut-off.
        assert!(found("../../etc/passwd\0.png").is_some_and(|f| f.certain()));
    }

    #[test]
    fn climbing_alone_is_not_certain() {
        for value in [
            "../images/logo.png",
            "../../../assets/logo.png",
            "../../../../x",
        ] {
            assert!(found(value).is_some_and(|f| !f.certain()), "{value}");
        }
    }

    #[test]
    fn absolute_sensitive_files_and_wrappers() {
        assert_eq!(
            found("/etc/passwd"),
            Some(PathFinding::Sensitive {
                target: "etc/passwd".to_string(),
                certain: true,
            })
        );
        assert!(found("C:\\Windows\\System32\\drivers").is_some());
        assert_eq!(
            found("php://filter/convert.base64-encode/resource=index"),
            Some(PathFinding::Wrapper { scheme: "php://" })
        );
        assert!(found(" FILE:///etc/passwd").is_some());
        assert!(found("data://text/plain;base64,AAAA").is_some_and(|f| f.certain()));
    }

    #[test]
    fn paths_that_ordinary_forms_quote_are_not_certain() {
        for value in [
            "/home/bob/.ssh/authorized_keys",
            "C:\\Windows\\System32\\drivers\\etc\\hosts",
            "data:image/png;base64,iVBORw0KGgo",
            "DATA:text/plain,hello",
        ] {
            assert!(found(value).is_some_and(|f| !f.certain()), "{value}");
        }
        // Climbing to them is another matter.
        assert!(found("../../../home/bob/.ssh/id_rsa").is_some_and(|f| f.certain()));
    }

    #[test]
    fn data_followed_by_text_is_not_a_url() {
        for value in [
            "Data: Q3 numbers attached",
            "data:",
            "data:image",
            "data:/x;",
        ] {
            assert_eq!(found(value), None, "{value}");
        }
    }

    #[test]
    fn ordinary_values_are_not_paths_or_are_harmless() {
        for value in [
            "hello",
            "a/b/c.png",
            "images/../logo.png",
            "/static/app.js",
            "2024/10/14",
            "etc/passwd is a file name in a sentence",
            "https://example.com/a/b",
            "",
        ] {
            assert_eq!(found(value), None, "{value}");
        }
    }
}
