//! Splits configuration text into logical lines and directive arguments.

/// A directive line after continuation lines have been joined.
pub(super) struct LogicalLine {
    /// Line number of the first physical line (1-based).
    pub line: u32,
    pub text: String,
}

/// A problem found while joining lines, reported as a syntax diagnostic.
pub(super) struct LineProblem {
    pub line: u32,
    pub message: &'static str,
}

/// Only these separate tokens. Unicode spaces such as U+00A0 are ordinary
/// characters: treating them as separators would split a pattern in two.
pub(super) fn is_blank(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// Joins physical lines that end in a backslash and drops blank and comment lines.
///
/// Joining happens before the comment check, as in the Apache configuration
/// syntax the language inherits. Implementations disagree on whether a comment
/// ending in a backslash continues onto the next line, so the one case where
/// the answer matters — the next line is not itself a comment — is reported
/// instead of being decided silently: a rule would otherwise disappear.
pub(super) fn logical_lines(source: &str) -> (Vec<LogicalLine>, Vec<LineProblem>) {
    // A byte-order mark would otherwise become part of the first directive name.
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);

    let mut lines = Vec::new();
    let mut problems = Vec::new();
    let mut pending: Option<LogicalLine> = None;

    for (index, raw) in source.lines().enumerate() {
        let number = u32::try_from(index + 1).unwrap_or(u32::MAX);
        let (body, continues) = match raw.strip_suffix('\\') {
            Some(body) => (body, true),
            None => (raw, false),
        };
        let mut current = match pending.take() {
            Some(open) => {
                if is_comment(&open.text) && !is_comment(body) && !body.trim().is_empty() {
                    problems.push(LineProblem {
                        line: number,
                        message:
                            "line is swallowed by the comment above, which ends in a backslash",
                    });
                }
                open
            }
            None => LogicalLine {
                line: number,
                text: String::new(),
            },
        };
        current.text.push_str(body);
        if continues {
            pending = Some(current);
        } else {
            push_if_directive(&mut lines, current);
        }
    }
    if let Some(last) = pending {
        if !is_comment(&last.text) {
            problems.push(LineProblem {
                line: last.line,
                message: "file ends in a line continuation",
            });
        }
        push_if_directive(&mut lines, last);
    }
    (lines, problems)
}

fn is_comment(text: &str) -> bool {
    text.trim_start().starts_with('#')
}

fn push_if_directive(out: &mut Vec<LogicalLine>, line: LogicalLine) {
    if !line.text.trim().is_empty() && !is_comment(&line.text) {
        out.push(line);
    }
}

/// Splits a logical line into blank-separated arguments, honouring quotes.
///
/// Inside a quoted argument a backslash always pairs with the next character.
/// The pair is unescaped only when that character is the quote itself; any
/// other pair, including `\\`, is kept as written so that regular expressions
/// reach the operator unchanged. Pairing matters even when nothing is
/// unescaped: in `"a\\"` the quote closes the argument.
pub(super) fn split_args(text: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut chars = text.chars().peekable();

    loop {
        while chars.next_if(|c| is_blank(*c)).is_some() {}
        let Some(&first) = chars.peek() else {
            return Ok(args);
        };

        let mut arg = String::new();
        if first == '"' || first == '\'' {
            chars.next();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '\\' {
                    match chars.next() {
                        Some(next) if next == first => arg.push(first),
                        Some(next) => {
                            arg.push('\\');
                            arg.push(next);
                        }
                        None => arg.push('\\'),
                    }
                } else if c == first {
                    closed = true;
                    break;
                } else {
                    arg.push(c);
                }
            }
            if !closed {
                return Err(format!("unterminated {first} quoted argument"));
            }
            if chars.peek().is_some_and(|c| !is_blank(*c)) {
                return Err("unexpected text directly after a quoted argument".to_string());
            }
        } else {
            while let Some(c) = chars.next_if(|c| !is_blank(*c)) {
                arg.push(c);
            }
        }
        args.push(arg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(source: &str) -> Vec<(u32, String)> {
        logical_lines(source)
            .0
            .into_iter()
            .map(|l| (l.line, l.text))
            .collect()
    }

    fn problems(source: &str) -> Vec<u32> {
        logical_lines(source).1.iter().map(|p| p.line).collect()
    }

    #[test]
    fn joins_continuation_lines_and_keeps_the_first_line_number() {
        let source =
            "# comment\n\nSecRule ARGS \"@rx a\" \\\n    \"id:1,\\\n    pass\"\nSecMarker X\n";
        assert_eq!(
            lines(source),
            vec![
                (
                    3,
                    "SecRule ARGS \"@rx a\"     \"id:1,    pass\"".to_string()
                ),
                (6, "SecMarker X".to_string()),
            ]
        );
        assert!(problems(source).is_empty());
    }

    #[test]
    fn a_rule_swallowed_by_a_comment_is_reported() {
        let source = "# see C:\\tmp\\\nSecRule ARGS \"@rx attack\" \"id:1,deny\"\nSecMarker X\n";
        assert_eq!(lines(source), vec![(3, "SecMarker X".to_string())]);
        assert_eq!(problems(source), vec![2]);
    }

    #[test]
    fn a_commented_out_multi_line_rule_is_not_a_problem() {
        let source = "#SecAction \\\n#    \"id:900000,\\\n#    pass\"\n\n# trailing \\\n\n";
        assert!(lines(source).is_empty());
        assert!(problems(source).is_empty());
    }

    #[test]
    fn a_continuation_at_end_of_file_is_reported() {
        assert_eq!(problems("SecMarker X \\\n"), vec![1]);
        assert!(problems("# comment \\\n").is_empty());
    }

    #[test]
    fn strips_a_byte_order_mark() {
        assert_eq!(
            lines("\u{feff}SecMarker X\n"),
            vec![(1, "SecMarker X".to_string())]
        );
    }

    #[test]
    fn handles_crlf_line_endings() {
        // `str::lines` strips the `\r`, so the backslash is still the last character.
        assert_eq!(
            lines("SecAction \\\r\n\"id:1\"\r\n"),
            vec![(1, "SecAction \"id:1\"".to_string())]
        );
    }

    #[test]
    fn splits_bare_and_quoted_arguments() {
        let got = split_args("SecRule\tARGS|TX:x \"@rx a b\" 'id:1,msg:x'").unwrap();
        assert_eq!(got, vec!["SecRule", "ARGS|TX:x", "@rx a b", "id:1,msg:x"]);
    }

    #[test]
    fn only_an_escaped_quote_is_unescaped() {
        let got = split_args(r#""@rx \"a\"\d\\b""#).unwrap();
        assert_eq!(got, vec![r#"@rx "a"\d\\b"#]);
    }

    #[test]
    fn a_trailing_escaped_backslash_does_not_escape_the_closing_quote() {
        let got = split_args(r#"SecRule ARGS "@rx a\\" "id:1""#).unwrap();
        assert_eq!(got, vec!["SecRule", "ARGS", r"@rx a\\", "id:1"]);
    }

    #[test]
    fn a_non_breaking_space_is_not_a_separator() {
        let got = split_args("SecMarker a\u{a0}b").unwrap();
        assert_eq!(got, vec!["SecMarker", "a\u{a0}b"]);
    }

    #[test]
    fn rejects_unterminated_and_glued_quotes() {
        assert!(split_args(r#"SecRule ARGS "@rx a"#).is_err());
        assert!(split_args(r#"SecRule ARGS "@rx a"x"#).is_err());
    }
}
