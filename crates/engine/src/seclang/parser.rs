//! Turns logical lines into directives.

use super::ast::{
    parse_id, Action, Diagnostic, DiagnosticKind, Directive, OperatorSpec, ParsedFile, Rule,
    RuleSelector, Selector, VariableSpec,
};
use super::lexer::{is_blank, logical_lines, split_args};
use super::names::{self, canonical};

/// Parses one configuration file.
///
/// The parser always returns everything it understood together with a
/// diagnostic for everything it did not; the caller decides whether a file
/// with diagnostics may be used.
#[must_use]
pub fn parse(source: &str) -> ParsedFile {
    let mut parser = Parser::default();
    let (lines, problems) = logical_lines(source);
    for problem in problems {
        parser.report(problem.line, DiagnosticKind::Syntax, problem.message);
    }
    for line in lines {
        parser.directive(line.line, &line.text);
    }
    parser.finish()
}

#[derive(Default)]
struct Parser {
    file: ParsedFile,
    /// A chain head and the links collected so far, while its last link still says `chain`.
    open_chain: Option<Rule>,
}

impl Parser {
    fn report(&mut self, line: u32, kind: DiagnosticKind, message: impl Into<String>) {
        self.file.diagnostics.push(Diagnostic {
            line,
            kind,
            message: message.into(),
        });
    }

    fn syntax(&mut self, line: u32, message: impl Into<String>) {
        self.report(line, DiagnosticKind::Syntax, message);
    }

    fn invalid_action(&mut self, line: u32, message: String) {
        self.report(line, DiagnosticKind::InvalidAction, message);
    }

    fn directive(&mut self, line: u32, text: &str) {
        let args = match split_args(text) {
            Ok(args) => args,
            Err(message) => {
                // The broken line may have been meant as the next link; either
                // way the chain cannot be trusted to continue past it.
                self.close_dangling_chain();
                return self.syntax(line, message);
            }
        };
        let Some((name, rest)) = args.split_first() else {
            return;
        };

        if name.eq_ignore_ascii_case("SecRule") {
            match self.rule(line, rest) {
                Some(rule) => self.push_rule(rule, true),
                None => self.close_dangling_chain(),
            }
            return;
        }
        // Only another SecRule can continue a chain.
        self.close_dangling_chain();

        if name.eq_ignore_ascii_case("SecAction") {
            let [actions] = rest else {
                return self.syntax(line, "SecAction takes one argument");
            };
            if let Some(actions) = self.actions(line, actions) {
                self.push_rule(
                    Rule {
                        line,
                        variables: Vec::new(),
                        operator: None,
                        actions,
                        chain: Vec::new(),
                    },
                    false,
                );
            }
        } else if name.eq_ignore_ascii_case("SecMarker") {
            let [label] = rest else {
                return self.syntax(line, "SecMarker takes one argument");
            };
            self.file.directives.push(Directive::Marker {
                line,
                label: label.clone(),
            });
        } else if name.eq_ignore_ascii_case("SecDefaultAction") {
            let [actions] = rest else {
                return self.syntax(line, "SecDefaultAction takes one argument");
            };
            if let Some(actions) = self.actions(line, actions) {
                for forbidden in ["chain", "id"] {
                    if actions.iter().any(|a| a.name == forbidden) {
                        self.invalid_action(
                            line,
                            format!("`{forbidden}` is not allowed in SecDefaultAction"),
                        );
                    }
                }
                self.file
                    .directives
                    .push(Directive::DefaultAction { line, actions });
            }
        } else if let Some(kind) = update_target_kind(name) {
            self.update_target(line, kind, rest);
        } else if name.eq_ignore_ascii_case("SecRuleUpdateActionById") {
            self.update_action(line, rest);
        } else if let Some(known) = canonical(names::DIRECTIVES, name) {
            self.file.directives.push(Directive::Other {
                line,
                name: known.to_string(),
                args: rest.to_vec(),
            });
        } else {
            // A misspelt `SecRule` must not turn into a directive that is kept and ignored.
            self.report(
                line,
                DiagnosticKind::UnknownDirective,
                format!("unknown directive `{name}`"),
            );
        }
    }

    fn rule(&mut self, line: u32, args: &[String]) -> Option<Rule> {
        let (variables, operator, actions) = match args {
            [variables, operator] => (variables, operator, None),
            [variables, operator, actions] => (variables, operator, Some(actions)),
            _ => {
                self.syntax(line, "SecRule takes two or three arguments");
                return None;
            }
        };
        let actions = match actions {
            Some(text) => self.actions(line, text)?,
            None => Vec::new(),
        };
        Some(Rule {
            line,
            variables: self.variables(line, variables),
            operator: Some(self.operator(line, operator)),
            actions,
            chain: Vec::new(),
        })
    }

    /// Adds a rule either to the open chain or to the file.
    ///
    /// `may_chain` is false for `SecAction`, which cannot start a chain.
    fn push_rule(&mut self, rule: Rule, may_chain: bool) {
        let mut continues = rule.has_action("chain");
        if continues && !may_chain {
            self.invalid_action(rule.line, "`chain` is not allowed in SecAction".to_string());
            continues = false;
        }
        match self.open_chain.take() {
            Some(mut head) => {
                // A rule that brings its own id or its own verdict was written as
                // a rule in its own right; the `chain` before it is the mistake,
                // and accepting it as a link would make that rule vanish.
                let head_only = rule.actions.iter().find(|a| {
                    matches!(a.name.as_str(), "id" | "phase" | "skip" | "skipAfter")
                        || names::DISRUPTIVE_ACTIONS.contains(&a.name.as_str())
                });
                if let Some(action) = head_only {
                    let message = format!(
                        "chained rule has `{}`, which only the first rule of a chain may have",
                        action.name
                    );
                    self.report(rule.line, DiagnosticKind::InvalidChainLink, message);
                }
                head.chain.push(rule);
                if continues {
                    self.open_chain = Some(head);
                } else {
                    self.file.directives.push(Directive::Rule(head));
                }
            }
            None => {
                // Only a stand-alone rule or a chain head needs an id; links are
                // addressed through their head.
                if rule.id().is_none() {
                    self.report(
                        rule.line,
                        DiagnosticKind::MissingId,
                        "rule has no numeric id",
                    );
                }
                if continues {
                    self.open_chain = Some(rule);
                } else {
                    self.file.directives.push(Directive::Rule(rule));
                }
            }
        }
    }

    /// A chain left open would silently turn its head into a rule that never fires.
    fn close_dangling_chain(&mut self) {
        if let Some(head) = self.open_chain.take() {
            let line = head.chain.last().map_or(head.line, |r| r.line);
            self.report(
                line,
                DiagnosticKind::DanglingChain,
                "rule ends with `chain` but is not followed by a valid SecRule",
            );
            self.file.directives.push(Directive::Rule(head));
        }
    }

    fn finish(mut self) -> ParsedFile {
        self.close_dangling_chain();
        self.file
    }

    fn update_target(&mut self, line: u32, kind: UpdateTargetKind, args: &[String]) {
        let (target, variables, replaced) = match args {
            [target, variables] => (target, variables, None),
            [target, variables, replaced] => (target, variables, Some(replaced)),
            _ => return self.syntax(line, "rule target update takes two or three arguments"),
        };
        let rules = match kind {
            UpdateTargetKind::Id => match parse_id_range(target) {
                Some((first, last)) => RuleSelector::Ids { first, last },
                None => return self.syntax(line, format!("invalid rule id or range `{target}`")),
            },
            UpdateTargetKind::Tag if !target.is_empty() => RuleSelector::Tag(target.clone()),
            UpdateTargetKind::Msg if !target.is_empty() => RuleSelector::Msg(target.clone()),
            UpdateTargetKind::Tag | UpdateTargetKind::Msg => {
                return self.syntax(line, "empty rule selector");
            }
        };
        let variables = self.variables(line, variables);
        let replaced = replaced.map_or_else(Vec::new, |text| self.variables(line, text));
        self.file.directives.push(Directive::UpdateTarget {
            line,
            rules,
            variables,
            replaced,
        });
    }

    fn update_action(&mut self, line: u32, args: &[String]) {
        let [id, actions] = args else {
            return self.syntax(line, "SecRuleUpdateActionById takes two arguments");
        };
        let Some(id) = parse_id(id) else {
            return self.syntax(line, format!("invalid rule id `{id}`"));
        };
        if let Some(actions) = self.actions(line, actions) {
            self.file
                .directives
                .push(Directive::UpdateAction { line, id, actions });
        }
    }

    fn variables(&mut self, line: u32, text: &str) -> Vec<VariableSpec> {
        let mut out = Vec::new();
        let mut rest = text;
        loop {
            match parse_variable(rest) {
                Ok((variable, remainder)) => {
                    match canonical(names::VARIABLES, &variable.name) {
                        Some(name) => out.push(VariableSpec {
                            name: name.to_string(),
                            ..variable
                        }),
                        None => {
                            self.report(
                                line,
                                DiagnosticKind::UnknownVariable,
                                format!("unknown variable `{}`", variable.name),
                            );
                        }
                    }
                    match remainder.strip_prefix('|') {
                        Some(next) => rest = next,
                        None if remainder.is_empty() => break,
                        None => {
                            self.syntax(line, format!("unexpected `{remainder}` in variable list"));
                            break;
                        }
                    }
                }
                Err(message) => {
                    self.syntax(line, message);
                    break;
                }
            }
        }
        out
    }

    /// Parses an operator argument.
    ///
    /// Blanks around the `!` and between the name and its argument are read
    /// differently by different implementations, and the difference can turn a
    /// negated word list into a negated regular expression. Those spellings
    /// are parsed in the most common reading and reported.
    fn operator(&mut self, line: u32, text: &str) -> OperatorSpec {
        let mut ambiguous = text.starts_with(is_blank);
        let text = text.trim_start_matches(is_blank);
        let (negated, text) = match text.strip_prefix('!') {
            Some(rest) => {
                ambiguous |= rest.starts_with(is_blank) || rest.starts_with('!');
                (true, rest.trim_start_matches(is_blank))
            }
            None => (false, text),
        };

        // Without an explicit `@name` the whole argument is a regular expression.
        let (name, argument) = match text.strip_prefix('@') {
            None => ("rx".to_string(), text),
            Some(named) => {
                let (name, argument) = match named.split_once(is_blank) {
                    Some((name, argument)) => {
                        ambiguous |= argument.starts_with(is_blank);
                        (name, argument.trim_start_matches(is_blank))
                    }
                    None => (named, ""),
                };
                match canonical(names::OPERATORS, name) {
                    Some(known) => (known.to_string(), argument),
                    None => {
                        self.report(
                            line,
                            DiagnosticKind::UnknownOperator,
                            format!("unknown operator `@{name}`"),
                        );
                        (name.to_string(), argument)
                    }
                }
            }
        };

        if ambiguous {
            self.report(
                line,
                DiagnosticKind::InvalidOperator,
                "blanks before the operator, after `!` or before the argument are read \
                 differently by different implementations; remove them",
            );
        }
        let takes_argument = !names::OPERATORS_WITHOUT_ARGUMENT.contains(&name.as_str());
        if takes_argument && argument.is_empty() {
            // An empty pattern matches everything; negated, it never matches.
            self.report(
                line,
                DiagnosticKind::InvalidOperator,
                format!("operator `@{name}` needs an argument"),
            );
        } else if !takes_argument && !argument.is_empty() {
            self.report(
                line,
                DiagnosticKind::InvalidOperator,
                format!("operator `@{name}` takes no argument"),
            );
        }

        OperatorSpec {
            name,
            argument: argument.to_string(),
            negated,
        }
    }

    /// Returns `None` when the list cannot be split at all. The directive is
    /// then dropped: keeping it with no actions would only add a misleading
    /// "no id" on top of the syntax error.
    fn actions(&mut self, line: u32, text: &str) -> Option<Vec<Action>> {
        let pieces = match split_actions(text) {
            Ok(pieces) => pieces,
            Err(message) => {
                self.syntax(line, message);
                return None;
            }
        };
        let mut out: Vec<Action> = Vec::new();
        for (name, value) in pieces {
            let Some(known) = canonical(names::ACTIONS, &name) else {
                self.report(
                    line,
                    DiagnosticKind::UnknownAction,
                    format!("unknown action `{name}`"),
                );
                continue;
            };
            let mut action = Action {
                name: known.to_string(),
                value,
            };
            self.check_action(line, &mut action);
            if matches!(known, "id" | "phase") && out.iter().any(|a| a.name == known) {
                self.invalid_action(line, format!("`{known}` is given more than once"));
            }
            out.push(action);
        }
        Some(out)
    }

    fn check_action(&mut self, line: u32, action: &mut Action) {
        let name = action.name.clone();
        let name = name.as_str();

        if names::ACTIONS_WITHOUT_VALUE.contains(&name) {
            if action.value.is_some() {
                // `chain:no` would otherwise still chain the next rule.
                self.invalid_action(line, format!("`{name}` takes no value"));
            }
            return;
        }
        let Some(value) = action.value.clone().filter(|v| !v.is_empty()) else {
            if name == "phase" {
                self.report(line, DiagnosticKind::InvalidPhase, "`phase` needs a value");
            } else if !names::ACTIONS_WITH_OPTIONAL_VALUE.contains(&name) {
                self.invalid_action(line, format!("`{name}` needs a value"));
            }
            return;
        };
        let value = value.as_str();

        match name {
            "t" => match canonical(names::TRANSFORMATIONS, value) {
                Some(canonical_name) => action.value = Some(canonical_name.to_string()),
                None => self.report(
                    line,
                    DiagnosticKind::UnknownTransformation,
                    format!("unknown transformation `{value}`"),
                ),
            },
            "phase" => {
                let valid = matches!(value, "1" | "2" | "3" | "4" | "5")
                    || canonical(names::PHASE_NAMES, value).is_some();
                if !valid {
                    self.report(
                        line,
                        DiagnosticKind::InvalidPhase,
                        format!("invalid phase `{value}`"),
                    );
                }
            }
            "id" => {
                if parse_id(value).is_none() {
                    self.invalid_action(line, format!("`{value}` is not a rule id"));
                }
            }
            "severity" => {
                let valid = matches!(value, "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7")
                    || canonical(names::SEVERITIES, value).is_some();
                if !valid {
                    self.invalid_action(line, format!("invalid severity `{value}`"));
                }
            }
            "status" => {
                let valid = value.len() == 3
                    && value
                        .parse::<u16>()
                        .is_ok_and(|code| (100..=599).contains(&code));
                if !valid {
                    self.invalid_action(line, format!("invalid status `{value}`"));
                }
            }
            "skip" => {
                if parse_id(value).is_none() {
                    self.invalid_action(line, format!("invalid skip count `{value}`"));
                }
            }
            "ctl" => match value.split_once('=') {
                Some((setting, _)) if canonical(names::CTL_SETTINGS, setting).is_some() => {}
                Some((setting, _)) => {
                    self.invalid_action(line, format!("unknown ctl setting `{setting}`"));
                }
                None => self.invalid_action(line, format!("`ctl:{value}` has no `=`")),
            },
            _ => {}
        }
    }
}

#[derive(Clone, Copy)]
enum UpdateTargetKind {
    Id,
    Tag,
    Msg,
}

fn update_target_kind(directive: &str) -> Option<UpdateTargetKind> {
    [
        ("SecRuleUpdateTargetById", UpdateTargetKind::Id),
        ("SecRuleUpdateTargetByTag", UpdateTargetKind::Tag),
        ("SecRuleUpdateTargetByMsg", UpdateTargetKind::Msg),
    ]
    .into_iter()
    .find(|(name, _)| name.eq_ignore_ascii_case(directive))
    .map(|(_, kind)| kind)
}

/// Parses `123` or `100-200` into an inclusive range.
fn parse_id_range(text: &str) -> Option<(u64, u64)> {
    match text.split_once('-') {
        None => parse_id(text).map(|id| (id, id)),
        Some((first, last)) => {
            let (first, last) = (parse_id(first)?, parse_id(last)?);
            (first <= last).then_some((first, last))
        }
    }
}

/// Parses one variable from the front of `text` and returns it with the unparsed remainder.
///
/// The name is returned as written; the caller resolves it against the known names.
fn parse_variable(text: &str) -> Result<(VariableSpec, &str), String> {
    let (exclude, count, rest) = if let Some(rest) = text.strip_prefix('!') {
        (true, false, rest)
    } else if let Some(rest) = text.strip_prefix('&') {
        (false, true, rest)
    } else {
        (false, false, text)
    };
    if rest.starts_with(['!', '&']) {
        return Err(format!(
            "`!` and `&` cannot be combined or repeated at `{text}`"
        ));
    }

    let name_len = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    if name_len == 0 {
        return Err(format!("expected a variable name at `{rest}`"));
    }
    let (name, rest) = rest.split_at(name_len);
    // `XML:/*` is an XPath expression, never a regular expression.
    let allows_regex = !name.eq_ignore_ascii_case("XML");

    let Some(after_colon) = rest.strip_prefix(':') else {
        let variable = VariableSpec {
            name: name.to_string(),
            selector: None,
            exclude,
            count,
        };
        return Ok((variable, rest));
    };

    let (selector, rest) = if let Some(quoted) = after_colon.strip_prefix('\'') {
        let end = find_unescaped(quoted, '\'')
            .ok_or_else(|| format!("unterminated quote in selector of `{name}`"))?;
        let inner = quoted[..end].replace("\\'", "'");
        (
            selector_from(name, &inner, allows_regex)?,
            &quoted[end + 1..],
        )
    } else {
        // An unquoted selector ends at the next `|`, even inside `/…/`: that is
        // how the variable list is split everywhere else, and reading on to a
        // later slash would merge the following variables into one pattern.
        let end = after_colon.find('|').unwrap_or(after_colon.len());
        let (inner, rest) = after_colon.split_at(end);
        // A blank or a comma inside an unquoted selector is where the list
        // may have been meant to split: read as part of the selector,
        // `ARGS:a,ARGS:b` and `ARGS:a ARGS:b` leave the second variable
        // unchecked, and a key with a stray blank matches nothing at all.
        // Neither shows afterwards, so the author has to say which is meant.
        // (That other implementations split on these characters is recalled,
        // not checked against their sources; the rule does not depend on it.)
        // The same goes for anything that is not printable ASCII (a no-break
        // space looks like a separator and is not one) and for quote
        // characters, which only quote when they wrap the whole selector.
        let stray = |c: char| !c.is_ascii_graphic() || matches!(c, ',' | '"' | '\'');
        if let Some(found) = inner.chars().find(|&c| stray(c)) {
            let what = match found {
                ',' => "a comma",
                '"' | '\'' => "a quote character",
                c if is_blank(c) => "a blank",
                _ => "a character outside printable ASCII",
            };
            return Err(format!(
                "selector `{}` of `{name}` contains {what}; separate variables \
                 with `|`, or put the selector in single quotes if this is one",
                inner.escape_default()
            ));
        }
        let selector = selector_from(name, inner, allows_regex)?;
        // `ARGS:/a/x/` is either one pattern with a slash in it or a typo
        // that closed the pattern early; an escaped slash says which.
        if matches!(&selector, Selector::Regex(pattern) if find_unescaped(pattern, '/').is_some()) {
            return Err(format!(
                "selector `{inner}` of `{name}` has an unescaped `/` inside the pattern; \
                 write it as `\\/`, or put the selector in single quotes"
            ));
        }
        (selector, rest)
    };

    let variable = VariableSpec {
        name: name.to_string(),
        selector: Some(selector),
        exclude,
        count,
    };
    Ok((variable, rest))
}

fn selector_from(name: &str, inner: &str, allows_regex: bool) -> Result<Selector, String> {
    if inner.is_empty() {
        return Err(format!("empty selector for `{name}`"));
    }
    let Some(after_slash) = inner.strip_prefix('/').filter(|_| allows_regex) else {
        return Ok(Selector::Key(inner.to_string()));
    };
    match after_slash.strip_suffix('/') {
        Some("") => Err(format!("empty regular expression in selector of `{name}`")),
        // An odd number of backslashes escapes the final slash, so the pattern
        // was never closed and what precedes it is not a valid expression.
        Some(pattern) if pattern.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 1 => {
            Err(format!(
                "selector `{}` of `{name}` ends in an escaped `/` and is not closed",
                inner.escape_default()
            ))
        }
        Some(pattern) => Ok(Selector::Regex(pattern.to_string())),
        None => Err(format!(
            "selector `{inner}` of `{name}` starts with `/` but is not closed; \
             a pattern that contains `|` must be quoted"
        )),
    }
}

/// Byte offset of the first `quote` not preceded by a backslash.
fn find_unescaped(text: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (index, c) in text.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == quote {
            return Some(index);
        }
    }
    None
}

/// Splits an action list on commas and returns `(name, value)` pairs.
///
/// A value may be wrapped in single quotes so that it can contain commas; the
/// quote only opens directly after the colon, and `\'` inside it is a literal quote.
fn split_actions(text: &str) -> Result<Vec<(String, Option<String>)>, String> {
    let mut out = Vec::new();
    let mut rest = text.trim();
    if rest.is_empty() {
        return Err("empty action list".to_string());
    }
    loop {
        let name_end = rest.find([':', ',']).unwrap_or(rest.len());
        let name = rest[..name_end].trim();
        if name.is_empty() {
            return Err("empty action; check for a stray comma".to_string());
        }
        rest = &rest[name_end..];

        let value = if let Some(after_colon) = rest.strip_prefix(':') {
            let after_colon = after_colon.trim_start();
            if let Some(quoted) = after_colon.strip_prefix('\'') {
                let end = find_unescaped(quoted, '\'')
                    .ok_or_else(|| format!("unterminated quote in action `{name}`"))?;
                rest = &quoted[end + 1..];
                Some(quoted[..end].replace("\\'", "'"))
            } else {
                let end = after_colon.find(',').unwrap_or(after_colon.len());
                rest = &after_colon[end..];
                Some(after_colon[..end].trim().to_string())
            }
        } else {
            None
        };
        out.push((name.to_string(), value));

        rest = rest.trim_start();
        match rest.strip_prefix(',') {
            // A comma must be followed by another action; the next turn of the
            // loop reports it if nothing follows.
            Some(next) => rest = next.trim_start(),
            None if rest.is_empty() => return Ok(out),
            None => return Err(format!("expected `,` after action `{name}`")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn only_rule(file: &ParsedFile) -> &Rule {
        assert_eq!(file.diagnostics, vec![], "unexpected diagnostics");
        match file.directives.as_slice() {
            [Directive::Rule(rule)] => rule,
            other => panic!("expected one rule, got {other:?}"),
        }
    }

    fn kinds(source: &str) -> Vec<DiagnosticKind> {
        let mut kinds: Vec<_> = parse(source).diagnostics.iter().map(|d| d.kind).collect();
        kinds.sort();
        kinds
    }

    fn rule_ids(file: &ParsedFile) -> Vec<(Option<u64>, usize)> {
        file.directives
            .iter()
            .filter_map(|d| match d {
                Directive::Rule(r) => Some((r.id(), r.chain.len())),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn parses_a_typical_rule() {
        let file = parse(
            "SecRule REQUEST_HEADERS:User-Agent|!ARGS:/^utm_/|&TX:score \"@rx (?i)nikto\" \\\n\
             \x20   \"id:913100,\\\n\
             \x20   phase:1,\\\n\
             \x20   block,\\\n\
             \x20   t:none,t:LOWERCASE,\\\n\
             \x20   msg:'Found scanner, really',\\\n\
             \x20   logdata:'Matched: %{TX.0} it\\'s',\\\n\
             \x20   severity:'CRITICAL',\\\n\
             \x20   ctl:ruleRemoveTargetById=942100;ARGS:foo,\\\n\
             \x20   setvar:'tx.score=+%{tx.critical_anomaly_score}'\"\n",
        );
        let rule = only_rule(&file);
        assert_eq!(rule.line, 1);
        assert_eq!(rule.id(), Some(913100));
        assert_eq!(
            rule.variables,
            vec![
                VariableSpec {
                    name: "REQUEST_HEADERS".into(),
                    selector: Some(Selector::Key("User-Agent".into())),
                    exclude: false,
                    count: false,
                },
                VariableSpec {
                    name: "ARGS".into(),
                    selector: Some(Selector::Regex("^utm_".into())),
                    exclude: true,
                    count: false,
                },
                VariableSpec {
                    name: "TX".into(),
                    selector: Some(Selector::Key("score".into())),
                    exclude: false,
                    count: true,
                },
            ]
        );
        assert_eq!(
            rule.operator,
            Some(OperatorSpec {
                name: "rx".into(),
                argument: "(?i)nikto".into(),
                negated: false,
            })
        );
        assert_eq!(rule.action_value("msg"), Some("Found scanner, really"));
        assert_eq!(rule.action_value("logdata"), Some("Matched: %{TX.0} it's"));
        assert_eq!(
            rule.action_value("ctl"),
            Some("ruleRemoveTargetById=942100;ARGS:foo")
        );
        assert_eq!(
            rule.action_value("setvar"),
            Some("tx.score=+%{tx.critical_anomaly_score}")
        );
        let transformations: Vec<_> = rule
            .actions
            .iter()
            .filter(|a| a.name == "t")
            .map(|a| a.value.as_deref().unwrap())
            .collect();
        assert_eq!(transformations, vec!["none", "lowercase"]);
    }

    #[test]
    fn operator_forms() {
        let file = parse(
            "SecRule ARGS \"!@streq a b\" \"id:1\"\n\
             SecRule ARGS \"^plain regex$\" \"id:2\"\n\
             SecRule ARGS \"@detectSQLi\" \"id:3\"\n\
             SecRule ARGS \"!@PM a b\" \"id:4\"\n\
             SecRule ARGS \"@rx a\u{a0}b\" \"id:5\"\n",
        );
        assert_eq!(file.diagnostics, vec![]);
        let operators: Vec<_> = file
            .directives
            .iter()
            .map(|d| match d {
                Directive::Rule(r) => r.operator.clone().unwrap(),
                other => panic!("{other:?}"),
            })
            .map(|o| (o.name, o.argument, o.negated))
            .collect();
        assert_eq!(
            operators,
            vec![
                ("streq".to_string(), "a b".to_string(), true),
                ("rx".to_string(), "^plain regex$".to_string(), false),
                ("detectSQLi".to_string(), String::new(), false),
                ("pm".to_string(), "a b".to_string(), true),
                // A non-breaking space is part of the pattern, not a separator.
                ("rx".to_string(), "a\u{a0}b".to_string(), false),
            ]
        );
    }

    #[test]
    fn operator_spellings_that_implementations_read_differently_are_reported() {
        for operator in [
            " foo",
            " !@pm a",
            "! @pm a b",
            "!!@rx a",
            "@rx  two blanks",
            "@rx\t\tfoo",
        ] {
            let source = format!("SecRule ARGS \"{operator}\" \"id:1\"\n");
            assert_eq!(
                kinds(&source),
                vec![DiagnosticKind::InvalidOperator],
                "{operator:?}"
            );
        }
    }

    #[test]
    fn an_operator_without_its_argument_is_reported() {
        // An empty pattern matches every request; a negated one matches none.
        for operator in ["", "!", "@rx", "@eq", "@pm ", "@detectSQLi junk"] {
            let source = format!("SecRule ARGS \"{operator}\" \"id:1\"\n");
            assert!(
                kinds(&source).contains(&DiagnosticKind::InvalidOperator),
                "{operator:?}"
            );
        }
    }

    #[test]
    fn an_unquoted_selector_ends_at_the_next_pipe() {
        let file = parse("SecRule ARGS:/^a\\/c$/|XML:/*|ARGS_NAMES \"@rx x\" \"id:1\"\n");
        let rule = only_rule(&file);
        assert_eq!(
            rule.variables
                .iter()
                .map(|v| (v.name.as_str(), v.selector.clone()))
                .collect::<Vec<_>>(),
            vec![
                ("ARGS", Some(Selector::Regex("^a\\/c$".into()))),
                ("XML", Some(Selector::Key("/*".into()))),
                ("ARGS_NAMES", None),
            ]
        );
    }

    #[test]
    fn an_unclosed_regex_selector_does_not_swallow_the_following_variables() {
        // Reading on to a later slash would leave ARGS unchecked, or leave the
        // rule with nothing but an exclusion.
        for variables in [
            "REQUEST_HEADERS:/foo|ARGS|REQUEST_COOKIES:/^sess/",
            "!ARGS:/^utm_|ARGS|REQUEST_COOKIES:/^x/",
            "ARGS:/^(a|b)$/",
            "ARGS:/a/x|TX",
            "ARGS://",
        ] {
            let source = format!("SecRule {variables} \"@rx attack\" \"id:1,deny\"\n");
            assert_eq!(kinds(&source), vec![DiagnosticKind::Syntax], "{variables}");
        }
    }

    fn selector_error(variables: &str) -> String {
        let file = parse(&format!(
            "SecRule {variables} \"@rx attack\" \"id:1,deny\"\n"
        ));
        match file.diagnostics.as_slice() {
            [only] => {
                assert_eq!(only.kind, DiagnosticKind::Syntax, "{variables}");
                only.message.clone()
            }
            other => panic!("{variables}: expected one diagnostic, got {other:?}"),
        }
    }

    #[test]
    fn a_comma_in_an_unquoted_selector_is_not_read_as_part_of_it() {
        // Each of these would otherwise parse cleanly while checking fewer
        // variables, or excluding fewer, than the author listed.
        for variables in [
            "ARGS:a,ARGS:b|REQUEST_COOKIES",
            "ARGS:a,b",
            "!ARGS:foo,!ARGS:bar",
            "XML:/*,ARGS:b",
            "ARGS:/^a/,ARGS:/^b/",
            "ARGS:/^a/,REQUEST_COOKIES:/x/|TX",
            "!ARGS:/^utm_/,REQUEST_COOKIES",
            "ARGS:/foo,ARGS:bar/",
            "!ARGS:/a,!ARGS:b/",
            "ARGS:/^a{1,3}$/",
            "ARGS:a,",
        ] {
            let message = selector_error(variables);
            assert!(
                message.contains("contains a comma"),
                "{variables}: {message}"
            );
        }
        let file = parse("SecRuleUpdateTargetById 1 \"!ARGS:foo,!ARGS:bar\"\n");
        assert_eq!(file.diagnostics.len(), 1);
        assert!(file.diagnostics[0].message.contains("contains a comma"));
    }

    #[test]
    fn a_blank_in_an_unquoted_selector_is_not_read_as_part_of_it() {
        // The whole list can be quoted, which lets blanks reach the selector.
        for variables in [
            "\"ARGS:a ARGS:b\"",
            "\"ARGS:foo REQUEST_COOKIES\"",
            "\"ARGS:foo\tARGS:bar\"",
            "\"ARGS:foo |REQUEST_COOKIES\"",
            "\"ARGS:foo \"",
            "\"ARGS: foo|TX\"",
            "\"ARGS:/^a b$/\"",
        ] {
            let message = selector_error(variables);
            assert!(
                message.contains("contains a blank"),
                "{variables}: {message}"
            );
        }
        let file = parse("SecRuleUpdateTargetById 1 \"!ARGS:foo !ARGS:bar\"\n");
        assert_eq!(file.diagnostics.len(), 1);
        assert!(file.diagnostics[0].message.contains("contains a blank"));
    }

    #[test]
    fn an_unescaped_slash_inside_an_unquoted_pattern_is_reported() {
        for variables in ["ARGS:/a/b/", "ARGS:/^[/]x$/"] {
            let message = selector_error(variables);
            assert!(message.contains("unescaped `/`"), "{variables}: {message}");
        }
    }

    #[test]
    fn only_printable_ascii_without_quotes_is_read_as_an_unquoted_selector() {
        // A no-break space is not a separator for the tokenizer, so the first
        // of these would otherwise swallow the operator into the key.
        for variables in [
            "ARGS:foo\u{a0}ARGS:bar",
            "ARGS:foo\u{a0}|TX",
            "ARGS:foo\u{b}|TX",
            "ARGS:foo\u{0}",
            "ARGS:foo\u{2028}bar",
            "ARGS:foo\u{ff0c}ARGS:bar",
            "ARGS:/foo\u{a0}ARGS:bar/",
        ] {
            let message = selector_error(variables);
            assert!(
                message.contains("outside printable ASCII"),
                "{variables}: {message}"
            );
            assert!(
                message.is_ascii(),
                "the message must not echo the raw character"
            );
        }
        let file = parse("SecRule ARGS:foo\u{a0}\"@rx attack\" \"id:1,deny\"\n");
        assert_eq!(file.diagnostics.len(), 1, "{:?}", file.diagnostics);
        assert!(file.diagnostics[0]
            .message
            .contains("outside printable ASCII"));
        for variables in ["ARGS:\"foo\"|TX", "ARGS:foo'", "ARGS:f'oo'|TX", "ARGS:it's"] {
            let message = selector_error(variables);
            assert!(
                message.contains("a quote character"),
                "{variables}: {message}"
            );
        }
    }

    #[test]
    fn an_escaped_final_slash_does_not_close_a_pattern() {
        for variables in [
            "ARGS:/abc\\/",
            "ARGS:/\\/",
            "\"ARGS:'/abc\\/'\"",
            "ARGS:/a\\\\\\/",
        ] {
            let message = selector_error(variables);
            assert!(message.contains("is not closed"), "{variables}: {message}");
        }
        let file = parse("SecRule ARGS:/a\\\\/ \"@rx x\" \"id:1\"\n");
        assert_eq!(
            only_rule(&file).variables[0].selector,
            Some(Selector::Regex("a\\\\".into()))
        );
    }

    #[test]
    fn quoting_a_selector_keeps_commas_blanks_and_slashes() {
        let file = parse(
            "SecRule \"ARGS:'/^a{1,3}$/'|ARGS:'a,b'|ARGS:' a b '|ARGS:'/x/,/y/'|XML:'//a[contains(.,1)]'|ARGS:/^a\\/b$/\" \"@rx x\" \"id:1\"\n",
        );
        let rule = only_rule(&file);
        assert_eq!(
            rule.variables
                .iter()
                .map(|v| v.selector.clone().unwrap())
                .collect::<Vec<_>>(),
            vec![
                Selector::Regex("^a{1,3}$".into()),
                Selector::Key("a,b".into()),
                Selector::Key(" a b ".into()),
                Selector::Regex("x/,/y".into()),
                Selector::Key("//a[contains(.,1)]".into()),
                Selector::Regex("^a\\/b$".into()),
            ]
        );
    }

    #[test]
    fn quoted_selectors() {
        // A selector containing a space needs the whole variable list quoted.
        let file = parse(
            "SecRule \"REQUEST_COOKIES:'/^a|b$/'|ARGS:'it\\'s a key'|XML:'//a/'\" \"@rx x\" \"id:1\"\n",
        );
        let rule = only_rule(&file);
        assert_eq!(
            rule.variables
                .iter()
                .map(|v| v.selector.clone().unwrap())
                .collect::<Vec<_>>(),
            vec![
                Selector::Regex("^a|b$".into()),
                Selector::Key("it's a key".into()),
                Selector::Key("//a/".into()),
            ]
        );
    }

    #[test]
    fn variable_prefixes_cannot_be_combined() {
        for variables in ["!&ARGS", "&!ARGS:a", "!!ARGS:b", "&&ARGS"] {
            let source = format!("SecRule {variables} \"@rx x\" \"id:1\"\n");
            assert_eq!(kinds(&source), vec![DiagnosticKind::Syntax], "{variables}");
        }
    }

    #[test]
    fn chained_rules_are_nested_under_their_head() {
        let file = parse(
            "SecRule ARGS \"@rx a\" \"id:1,phase:2,deny,chain\"\n\
             SecRule ARGS \"@rx b\" \"t:none,setvar:tx.a=1,chain\"\n\
             SecRule ARGS \"@rx c\"\n\
             SecRule ARGS \"@rx d\" \"id:2\"\n",
        );
        assert_eq!(file.diagnostics, vec![]);
        assert_eq!(rule_ids(&file), vec![(Some(1), 2), (Some(2), 0)]);
    }

    #[test]
    fn a_rule_with_its_own_id_or_verdict_is_not_accepted_as_a_chain_link() {
        // The usual cause is a stray `chain` on the rule before; rule 2 would
        // otherwise stop existing as a rule of its own, without a word.
        assert_eq!(
            kinds(
                "SecRule ARGS \"@rx a\" \"id:1,phase:2,pass,chain\"\n\
                 SecRule ARGS \"@rx attack\" \"id:2,phase:1,deny\"\n"
            ),
            vec![DiagnosticKind::InvalidChainLink]
        );
        for action in ["deny", "block", "phase:2", "skipAfter:END", "skip:1"] {
            let source = format!(
                "SecRule ARGS \"@rx a\" \"id:1,chain\"\nSecRule ARGS \"@rx b\" \"{action}\"\n"
            );
            assert_eq!(
                kinds(&source),
                vec![DiagnosticKind::InvalidChainLink],
                "{action}"
            );
        }
    }

    #[test]
    fn a_chain_that_is_not_continued_is_reported() {
        assert_eq!(
            kinds("SecRule ARGS \"@rx a\" \"id:1,chain\"\n"),
            vec![DiagnosticKind::DanglingChain]
        );

        let interrupted = parse("SecRule ARGS \"@rx a\" \"id:1,chain\"\nSecMarker END\n");
        assert_eq!(interrupted.diagnostics.len(), 1);
        assert_eq!(
            interrupted.diagnostics[0].kind,
            DiagnosticKind::DanglingChain
        );
        // The head is kept so that the caller can see which rule is broken.
        assert_eq!(interrupted.directives.len(), 2);
    }

    #[test]
    fn a_broken_link_closes_the_chain_instead_of_capturing_the_next_rule() {
        for broken in [
            "SecRule ARGS \"@rx b\" \"msg:'open\"",
            "SecRule ARGS \"@rx b",
            "SecMarker \"X",
            "SecRule ARGS",
        ] {
            let source = format!(
                "SecRule ARGS \"@rx a\" \"id:1,chain\"\n{broken}\nSecRule ARGS \"@rx attack\" \"id:2,deny\"\n"
            );
            let file = parse(&source);
            assert_eq!(
                kinds(&source),
                vec![DiagnosticKind::Syntax, DiagnosticKind::DanglingChain],
                "{broken}"
            );
            // Rule 2 stays a rule of its own.
            assert_eq!(
                rule_ids(&file),
                vec![(Some(1), 0), (Some(2), 0)],
                "{broken}"
            );
        }
    }

    #[test]
    fn chain_is_not_allowed_where_it_cannot_work() {
        let file =
            parse("SecAction \"id:1,pass,chain\"\nSecRule ARGS \"@rx attack\" \"id:2,deny\"\n");
        assert_eq!(
            file.diagnostics.iter().map(|d| d.kind).collect::<Vec<_>>(),
            vec![DiagnosticKind::InvalidAction]
        );
        assert_eq!(rule_ids(&file), vec![(Some(1), 0), (Some(2), 0)]);

        assert_eq!(
            kinds("SecDefaultAction \"phase:1,pass,chain,id:5\"\n"),
            vec![DiagnosticKind::InvalidAction, DiagnosticKind::InvalidAction]
        );
    }

    #[test]
    fn unknown_names_are_reported_not_dropped_silently() {
        assert_eq!(
            kinds(
                "SecRule ARGS|NOPE \"@frobnicate x\" \"id:1,phase:9,t:rot13,explode\"\n\
                 SecRule ARGS \"@rx x\" \"phase:2\"\n"
            ),
            vec![
                DiagnosticKind::UnknownVariable,
                DiagnosticKind::UnknownOperator,
                DiagnosticKind::UnknownAction,
                DiagnosticKind::UnknownTransformation,
                DiagnosticKind::InvalidPhase,
                DiagnosticKind::MissingId,
            ]
        );
    }

    #[test]
    fn an_unknown_directive_is_reported_not_kept_and_ignored() {
        for source in [
            "SecRul ARGS \"@rx a\" \"id:1,deny\"\n",
            "SecRuleEngin On\n",
            // What is left when a blank after the continuation backslash ends a rule early.
            "\"id:1,deny\"\n",
        ] {
            let file = parse(source);
            assert_eq!(
                kinds(source),
                vec![DiagnosticKind::UnknownDirective],
                "{source}"
            );
            assert!(file.directives.is_empty(), "{source}");
        }
        // A byte-order mark is not part of the first directive name.
        let file = parse("\u{feff}SecRule ARGS \"@rx a\" \"id:1,deny\"\n");
        assert_eq!(only_rule(&file).id(), Some(1));
    }

    #[test]
    fn action_values_are_checked() {
        for actions in [
            "id:1,severity:CRITCAL",
            "id:1,ctl:ruleRemoveByld=5",
            "id:1,ctl:ruleEngine",
            "id:1,setvar:",
            "id:1,skipAfter",
            "id:1,status:abc",
            "id:1,status:999",
            "id:1,deny:now",
            "id:1,msg",
            "id:1,tag:",
            "id:+5",
            "id:99999999999999999999999",
            "id:1,id:2",
            "id:1,phase:2,phase:5",
            "id:1,skip:x",
        ] {
            let source = format!("SecRule ARGS \"@rx a\" \"{actions}\"\n");
            assert!(
                kinds(&source).contains(&DiagnosticKind::InvalidAction),
                "{actions}"
            );
        }
        // `chain:no` must not chain the next rule quietly.
        assert!(kinds(
            "SecRule ARGS \"@rx a\" \"id:1,chain:no\"\nSecRule ARGS \"@rx b\" \"t:none\"\n"
        )
        .contains(&DiagnosticKind::InvalidAction));
        assert_eq!(
            kinds(
                "SecRule ARGS \"@rx a\" \"id:1,severity:critical,status:403,allow,allow:phase\"\n"
            ),
            vec![]
        );
    }

    #[test]
    fn syntax_errors_carry_the_line_number() {
        let file = parse("\n\nSecRule ARGS \"@rx a\n");
        assert_eq!(file.diagnostics.len(), 1);
        assert_eq!(file.diagnostics[0].kind, DiagnosticKind::Syntax);
        assert_eq!(file.diagnostics[0].line, 3);

        for source in [
            "SecRule ARGS\n",
            "SecAction \"id:1,msg:'open\"\n",
            "SecRule ARGS:'open \"@rx a\" \"id:1\"\n",
            "SecAction \"id:1,pass,\"\n",
            "SecAction \"id:1,,pass\"\n",
            "SecAction \"\"\n",
        ] {
            assert_eq!(kinds(source), vec![DiagnosticKind::Syntax], "{source}");
        }
    }

    #[test]
    fn other_directives() {
        let file = parse(
            "secruleengine DetectionOnly\n\
             SecMarker \"END-HOST-CHECK\"\n\
             SecDefaultAction \"phase:1,log,auditlog,pass\"\n\
             SecAction \"id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=1\"\n\
             SecComponentSignature \"OWASP_CRS/4.30.0\"\n",
        );
        assert_eq!(file.diagnostics, vec![]);
        assert_eq!(file.directives.len(), 5);
        assert_eq!(
            file.directives[0],
            Directive::Other {
                line: 1,
                name: "SecRuleEngine".into(),
                args: vec!["DetectionOnly".into()],
            }
        );
        assert_eq!(
            file.directives[1],
            Directive::Marker {
                line: 2,
                label: "END-HOST-CHECK".into(),
            }
        );
        match &file.directives[3] {
            Directive::Rule(rule) => {
                assert!(rule.operator.is_none() && rule.variables.is_empty());
                assert_eq!(
                    rule.action_value("setvar"),
                    Some("tx.blocking_paranoia_level=1")
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn rule_update_directives_are_parsed_and_checked() {
        let file = parse(
            "SecRuleUpdateTargetById 942100 \"!REQUEST_COOKIES:/^_ga(?:_\\w+)?$/\"\n\
             SecRuleUpdateTargetById 100-200 \"!ARGS:foo|!ARGS:bar\"\n\
             SecRuleUpdateTargetByTag \"attack-sqli\" \"!ARGS:q\"\n\
             SecRuleUpdateActionById 942100 \"pass,nolog\"\n",
        );
        assert_eq!(file.diagnostics, vec![]);
        assert_eq!(
            file.directives[0],
            Directive::UpdateTarget {
                line: 1,
                rules: RuleSelector::Ids {
                    first: 942100,
                    last: 942100,
                },
                variables: vec![VariableSpec {
                    name: "REQUEST_COOKIES".into(),
                    selector: Some(Selector::Regex("^_ga(?:_\\w+)?$".into())),
                    exclude: true,
                    count: false,
                }],
                replaced: vec![],
            }
        );
        assert!(matches!(
            &file.directives[1],
            Directive::UpdateTarget { rules: RuleSelector::Ids { first: 100, last: 200 }, variables, .. }
                if variables.len() == 2
        ));
        assert!(matches!(
            &file.directives[2],
            Directive::UpdateTarget { rules: RuleSelector::Tag(tag), .. } if tag == "attack-sqli"
        ));
        assert!(matches!(
            &file.directives[3],
            Directive::UpdateAction { id: 942100, actions, .. } if actions.len() == 2
        ));

        assert_eq!(
            kinds("SecRuleUpdateTargetById 942100 !NOPE:foo\n"),
            vec![DiagnosticKind::UnknownVariable]
        );
        assert_eq!(
            kinds("SecRuleUpdateTargetById 9x \"!ARGS:foo\"\n"),
            vec![DiagnosticKind::Syntax]
        );
        assert_eq!(
            kinds("SecRuleUpdateTargetById 200-100 \"!ARGS:foo\"\n"),
            vec![DiagnosticKind::Syntax]
        );
        assert_eq!(
            kinds("SecRuleUpdateActionById 1 \"t:rot13,explode\"\n"),
            vec![
                DiagnosticKind::UnknownAction,
                DiagnosticKind::UnknownTransformation
            ]
        );
    }
}
