//! Command injection.
//!
//! Injection into a shell needs two things: a way to start a new command
//! (a separator, a substitution) and a command. The value is first stripped
//! of what a shell removes before it runs a word, quotes, backslashes and
//! empty expansions, so `c'a't`, `c\at` and `ca$@t` all read as `cat`; then
//! the word after every command start is compared with known commands.

/// Commands that are rarely an ordinary word: one of them after a command
/// start is enough.
const STRONG: &[&str] = &[
    "bash",
    "sh",
    "zsh",
    "ksh",
    "csh",
    "dash",
    "busybox",
    "powershell",
    "pwsh",
    "cmd",
    "whoami",
    "uname",
    "id",
    "ifconfig",
    "ipconfig",
    "hostname",
    "wget",
    "curl",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "telnet",
    "ssh",
    "scp",
    "nslookup",
    "dig",
    "ping",
    "python",
    "python2",
    "python3",
    "perl",
    "ruby",
    "php",
    "node",
    "lua",
    "chmod",
    "chown",
    "mkfifo",
    "base64",
    "xxd",
    "passwd",
    "useradd",
    "crontab",
    "systemctl",
    "sudo",
    "su",
    "nohup",
    "certutil",
    "bitsadmin",
    "rundll32",
    "regsvr32",
    "wmic",
    "net1",
    "tftp",
    "awk",
    "gawk",
    "sed",
    "env",
    "printenv",
    "getent",
    "netstat",
    "ss",
];

/// Strong commands that are also words in prose or in a list of skills
/// (`Java & Python`, `Thanks!\nPing me`, `R&D; ss`): found, but never certain.
const COMMON: &[&str] = &[
    "id", "su", "ss", "sh", "cmd", "ping", "node", "php", "python", "python2", "python3", "perl",
    "ruby", "lua", "ssh", "sudo", "env", "dig", "hostname", "base64", "curl", "sed", "awk",
    "telnet", "passwd",
];

/// Commands that are also ordinary words: they count only with an argument
/// that looks like a shell argument (an option, a path, a variable).
const WEAK: &[&str] = &[
    "cat", "ls", "dir", "echo", "find", "head", "tail", "more", "less", "kill", "ps", "rm", "cp",
    "mv", "touch", "type", "set", "sleep", "time", "who", "w", "date", "grep", "sort", "tar",
    "gzip", "zip", "unzip", "mount", "net", "tee", "xargs", "exec", "eval", "export", "source",
    "nl", "od", "strings", "file", "stat", "wc",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShellFinding {
    pub(crate) command: String,
    /// Strong enough to stand on its own: a known command in `$(…)`, or a
    /// strong command that is not also a common word, after a separator and
    /// followed by what reads as its arguments. Backticks are not enough:
    /// Markdown quotes code in them (``Run `ls -la` ``).
    pub(crate) certain: bool,
}

/// The value as a shell would see its words: quotes and backslashes gone,
/// empty expansions removed, `$IFS` read as a blank.
fn unquote(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        let rest = &value[i..];
        if rest.starts_with(b"${IFS}") {
            out.push(b' ');
            i += 6;
        } else if rest.starts_with(b"$IFS") {
            out.push(b' ');
            i += 4;
        } else if rest.starts_with(b"$@") || rest.starts_with(b"$*") {
            i += 2;
        } else if matches!(value[i], b'\'' | b'"') {
            i += 1;
        } else if value[i] == b'\\' && rest.get(1).is_some_and(|b| *b != b'\n') {
            out.push(value[i + 1]);
            i += 2;
        } else {
            out.push(value[i]);
            i += 1;
        }
    }
    out
}

fn word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'/')
}

/// The command word at the start of `rest`, after blanks, a leading path
/// (`/bin/`, `/usr/bin/`) and opening braces or parentheses; and whether a
/// brace came first (`{cat,/etc/passwd}` is a command without blanks).
fn command_at(rest: &[u8]) -> (String, &[u8], bool) {
    let rest = rest.trim_ascii_start();
    let skip = rest
        .iter()
        .position(|b| !matches!(b, b'{' | b'(' | b' ' | b'\t'))
        .unwrap_or(rest.len());
    let braced = rest[..skip].contains(&b'{');
    let rest = &rest[skip..];
    let end = rest
        .iter()
        .position(|&b| !word_byte(b))
        .unwrap_or(rest.len());
    let word = &rest[..end];
    let name = word.rsplit(|&b| b == b'/').next().unwrap_or(word);
    (
        String::from_utf8_lossy(name).to_ascii_lowercase(),
        &rest[end..],
        braced,
    )
}

/// Whether what follows a command word reads as its arguments.
fn shell_arguments(after: &[u8]) -> bool {
    let after = after.trim_ascii_start();
    matches!(
        after.first(),
        None | Some(
            b'-' | b'/' | b'~' | b'$' | b'.' | b'<' | b'>' | b'|' | b';' | b'&' | b'`' | b')'
        )
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
    Separator,
    Backtick,
    Dollar,
}

/// Where a new command may begin. A run of separators and blanks is one
/// start, at its end: a start per byte would make each look past the same
/// blanks again, and a value of nothing but line breaks quadratic.
fn starts(value: &[u8]) -> Vec<(usize, Start)> {
    let separator = |b: u8| matches!(b, b';' | b'|' | b'&' | b'\n' | b'\r');
    let mut starts = Vec::new();
    let mut i = 0;
    while i < value.len() {
        match value[i] {
            b if separator(b) => {
                let mut end = i + 1;
                while value
                    .get(end)
                    .is_some_and(|&b| separator(b) || b.is_ascii_whitespace())
                {
                    end += 1;
                }
                starts.push((end, Start::Separator));
                i = end;
                continue;
            }
            b'`' => starts.push((i + 1, Start::Backtick)),
            b'$' if value.get(i + 1) == Some(&b'(') => {
                starts.push((i + 2, Start::Dollar));
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    starts
}

/// What, if anything, `value` runs in a shell.
pub(crate) fn analyze(value: &[u8]) -> Option<ShellFinding> {
    let value = unquote(value);
    let mut first = None;
    for (at, start) in starts(&value) {
        let (command, after, braced) = command_at(&value[at..]);
        // `&id=7` in a query string, `\nX=1` in a list of settings: a name
        // given a value, not a command.
        if command.is_empty() || after.first() == Some(&b'=') {
            continue;
        }
        let strong = STRONG.contains(&command.as_str());
        let weak = WEAK.contains(&command.as_str());
        let arguments = shell_arguments(after) || (braced && after.first() == Some(&b','));
        if !(strong || (weak && (start != Start::Separator || arguments))) {
            continue;
        }
        let certain = match start {
            Start::Dollar => true,
            Start::Backtick => false,
            Start::Separator => strong && arguments && !COMMON.contains(&command.as_str()),
        };
        let finding = ShellFinding { command, certain };
        if certain {
            return Some(finding);
        }
        first.get_or_insert(finding);
    }
    first
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(value: &str) -> Option<String> {
        analyze(value.as_bytes()).map(|finding| finding.command)
    }

    #[test]
    fn a_command_after_a_separator_or_in_a_substitution() {
        assert_eq!(command("127.0.0.1; id"), Some("id".into()));
        assert_eq!(command("x|whoami"), Some("whoami".into()));
        assert_eq!(command("a && /bin/cat /etc/passwd"), Some("cat".into()));
        assert_eq!(command("$(curl http://x/y)"), Some("curl".into()));
        assert_eq!(command("`uname -a`"), Some("uname".into()));
        assert_eq!(command("x\nls -la"), Some("ls".into()));
        assert_eq!(command("1;{cat,/etc/passwd}"), Some("cat".into()));
    }

    #[test]
    fn what_a_shell_removes_does_not_hide_the_command() {
        assert_eq!(command(";c'a't /etc/passwd"), Some("cat".into()));
        assert_eq!(command(";c\\at /etc/passwd"), Some("cat".into()));
        assert_eq!(command(";w$@hoami"), Some("whoami".into()));
        assert_eq!(command(";cat${IFS}/etc/passwd"), Some("cat".into()));
        assert_eq!(command("|\"who\"ami"), Some("whoami".into()));
    }

    fn certain(value: &str) -> bool {
        analyze(value.as_bytes()).is_some_and(|finding| finding.certain)
    }

    #[test]
    fn only_unambiguous_command_lines_are_certain() {
        for value in [
            "127.0.0.1;whoami",
            "x|uname -a",
            "$(cat /etc/passwd)",
            "a; ls\n;whoami",
        ] {
            assert!(certain(value), "{value}");
        }
        for value in [
            "lang=en|id",
            "Hello team,\nId like to book a room",
            "Thanks!\nPing me tomorrow",
            "1st line\nsudo make me a sandwich",
            "Java & Python developer",
            "Skills: HTML; CSS; PHP; Node",
            "O'Reilly; SSH keys",
            "Rock & Roll | Perl",
            "R&D; ss",
            "Run `ls -la` in the folder",
            "Use `curl` to call the API",
            "k8&Sh!x2pQ",
            "Rock & bash fans",
        ] {
            assert!(!certain(value), "{value}");
        }
    }

    #[test]
    fn a_run_of_separators_is_one_start() {
        assert_eq!(starts(&[b'\n'; 4096]), [(4096, Start::Separator)]);
        assert_eq!(
            starts(b"a; \n|& b;c"),
            [(7, Start::Separator), (9, Start::Separator)]
        );
        assert_eq!(command(";;\n \t whoami"), Some("whoami".into()));
    }

    #[test]
    fn a_name_given_a_value_is_not_a_command() {
        for value in ["/items?page=2&id=7", "prefs=lang=en&id=5", "user=bob&id=12"] {
            assert_eq!(command(value), None, "{value}");
        }
    }

    #[test]
    fn ordinary_text_is_not_a_command() {
        for value in [
            "fish; cat food is good",
            "salt & pepper",
            "Tom & Jerry; time flies",
            "a|b|c",
            "price: $(4.50)",
            "id",
            "cat /etc/passwd",
            "",
        ] {
            assert_eq!(command(value), None, "{value}");
        }
    }
}
