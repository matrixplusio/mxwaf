//! The threat model: a table from what a value does to what that means.
//!
//! An analyzer says what effect a value has under a reading (where in its
//! language the value is assumed to land); the table says, for that effect,
//! reading and the kind of place the value came from, which category of
//! attack it is, how sure that is, and one line for operators. Kept as data
//! rather than branches in the analyzers, so that changing a confidence is
//! a change to the table, reviewed and measured on its own, and every
//! verdict can name the row it came from (docs/design/semantic-engine.md,
//! section 6).
//!
//! The format, one row per line, tab-separated, `#` starting a comment:
//!
//! ```text
//! effect<TAB>reading<TAB>location<TAB>category<TAB>confidence<TAB>explanation
//! ```
//!
//! `reading` and `location` may be `*`, for any. A lookup takes the most
//! specific row: an exact reading counts for more than an exact location,
//! and `header:<name>` for more than `header`. Two rows with the same
//! effect, reading and location are an error, so no lookup has two answers.

use crate::category::Category;

/// How sure a row is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Recorded only.
    Low,
    /// Scored and recorded; blocks only together with other signals.
    Medium,
    /// Blocks on its own.
    High,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// The kinds of place a value comes from, as rows name them. A request
/// header is `header:<name>` in lower case; `header` alone in a row stands
/// for any header.
pub const LOCATION_CLASSES: &[&str] = &[
    "arg",
    "arg-name",
    "cookie",
    "cookie-name",
    "header",
    "json-key",
    "xml-text",
    "xml-name",
    "path",
    "file-name",
    "raw-body",
];

/// One row of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub effect: String,
    /// `*` for any reading.
    pub reading: String,
    /// `*` for any place.
    pub location: String,
    pub category: Category,
    pub level: Level,
    pub explanation: String,
}

impl Row {
    /// What names the row in a verdict: its key, which is unique.
    #[must_use]
    pub fn id(&self) -> String {
        format!("{}/{}/{}", self.effect, self.reading, self.location)
    }

    /// How specific the row is for a lookup it matches; see the module.
    fn specificity(&self) -> u8 {
        let reading = if self.reading == "*" { 0 } else { 4 };
        let location = match self.location.as_str() {
            "*" => 0,
            "header" => 1,
            _ => 2,
        };
        reading + location
    }

    fn matches(&self, effect: &str, reading: &str, location: &str) -> bool {
        self.effect == effect
            && (self.reading == "*" || self.reading == reading)
            && (self.location == "*"
                || self.location == location
                || (self.location == "header" && location.starts_with("header:")))
    }
}

/// A loaded table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThreatModel {
    rows: Vec<Row>,
}

/// The table the engine ships with.
const BUILTIN: &str = include_str!("threats.tsv");

/// Longest explanation a row may have: it is shown in a line of an event.
pub const MAX_EXPLANATION_BYTES: usize = 200;

fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn location_problem(location: &str) -> Option<String> {
    if location == "*" || LOCATION_CLASSES.contains(&location) {
        return None;
    }
    match location.strip_prefix("header:") {
        Some(name) if is_token(name) => None,
        _ => Some(format!("unknown location `{location}`")),
    }
}

impl ThreatModel {
    /// The table the engine ships with, and what is wrong with it (nothing,
    /// as a test makes sure).
    #[must_use]
    pub fn builtin() -> (Self, Vec<String>) {
        Self::parse(BUILTIN)
    }

    /// Reads a table. A row with anything wrong is left out and each problem
    /// is listed with its line; nothing is dropped without being listed.
    #[must_use]
    pub fn parse(text: &str) -> (Self, Vec<String>) {
        let mut rows: Vec<Row> = Vec::new();
        let mut problems = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let number = index + 1;
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            let [effect, reading, location, category, level, explanation] = fields[..] else {
                problems.push(format!(
                    "line {number}: {} fields, expected 6 separated by tabs",
                    fields.len()
                ));
                continue;
            };
            let mut wrong = Vec::new();
            match effect.split_once('.') {
                Some((language, name)) if is_token(language) && is_token(name) => {}
                _ => wrong.push(format!("effect `{effect}` is not `language.effect`")),
            }
            if reading != "*" && !is_token(reading) {
                wrong.push(format!("reading `{reading}` is not `*` or a name"));
            }
            wrong.extend(location_problem(location));
            let category = Category::from_name(category);
            if category.is_none() {
                wrong.push(format!("unknown category `{}`", fields[3]));
            }
            let level = match level {
                "high" => Some(Level::High),
                "medium" => Some(Level::Medium),
                "low" => Some(Level::Low),
                _ => {
                    wrong.push(format!("confidence `{level}` is not high, medium or low"));
                    None
                }
            };
            if explanation.trim().is_empty() {
                wrong.push("no explanation".to_string());
            } else if explanation.len() > MAX_EXPLANATION_BYTES {
                wrong.push(format!(
                    "explanation longer than {MAX_EXPLANATION_BYTES} bytes"
                ));
            } else if explanation.chars().any(char::is_control) {
                wrong.push("explanation holds a control character".to_string());
            }
            if rows
                .iter()
                .any(|r| r.effect == effect && r.reading == reading && r.location == location)
            {
                wrong.push(format!("`{effect}/{reading}/{location}` is given twice"));
            }
            match (category, level) {
                (Some(category), Some(level)) if wrong.is_empty() => rows.push(Row {
                    effect: effect.to_string(),
                    reading: reading.to_string(),
                    location: location.to_string(),
                    category,
                    level,
                    explanation: explanation.to_string(),
                }),
                _ => problems.extend(wrong.into_iter().map(|w| format!("line {number}: {w}"))),
            }
        }
        (Self { rows }, problems)
    }

    #[must_use]
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// The row for an effect found under a reading in a place, if any.
    /// `location` is a class from [`LOCATION_CLASSES`], or `header:<name>`.
    #[must_use]
    pub fn lookup(&self, effect: &str, reading: &str, location: &str) -> Option<&Row> {
        self.rows
            .iter()
            .filter(|row| row.matches(effect, reading, location))
            .max_by_key(|row| row.specificity())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_builtin_table_loads_whole() {
        let (_, problems) = ThreatModel::builtin();
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn the_most_specific_row_answers() {
        let text = "# effect\treading\tlocation\tcategory\tconfidence\texplanation\n\
            sql.tautology-after-close\t*\t*\tsqli\tmedium\tCloses a string and adds an always-true condition\n\
            sql.tautology-after-close\tsingle-quoted\t*\tsqli\thigh\tCloses a quoted string\n\
            sql.tautology-after-close\t*\theader\tsqli\tlow\tIn a header\n\
            sql.tautology-after-close\t*\theader:referer\tsqli\tmedium\tIn the Referer\n";
        let (model, problems) = ThreatModel::parse(text);
        assert!(problems.is_empty(), "{problems:?}");
        let level = |reading: &str, location: &str| {
            model
                .lookup("sql.tautology-after-close", reading, location)
                .map(|row| row.level)
        };
        assert_eq!(level("number", "arg"), Some(Level::Medium));
        assert_eq!(level("single-quoted", "arg"), Some(Level::High));
        assert_eq!(level("number", "header:user-agent"), Some(Level::Low));
        assert_eq!(level("number", "header:referer"), Some(Level::Medium));
        assert_eq!(level("single-quoted", "header:referer"), Some(Level::High));
        assert_eq!(model.lookup("sql.union-select", "number", "arg"), None);
        assert_eq!(
            model.rows()[1].id(),
            "sql.tautology-after-close/single-quoted/*"
        );
    }

    #[test]
    fn every_problem_is_listed_and_its_row_left_out() {
        let text = "sql.union-select\t*\t*\tsqli\thigh\tA whole union query\n\
            sql.union-select\t*\t*\tsqli\tmedium\tAgain\n\
            union-select\t*\t*\tsqli\thigh\tNo language\n\
            sql.x\t*\tquery\tsqli\thigh\tUnknown place\n\
            sql.y\t*\t*\tsql\thigh\tUnknown category\n\
            sql.z\t*\t*\tsqli\tcertain\tUnknown confidence\n\
            sql.w\t*\t*\tsqli\thigh\t\n\
            sql.v\t*\t*\tsqli\thigh\n\
            sql.u\tSingle\theader:Referer\tsqli\thigh\tUpper case\n";
        let (model, problems) = ThreatModel::parse(text);
        assert_eq!(model.rows().len(), 1);
        assert_eq!(model.rows()[0].level, Level::High);
        assert_eq!(problems.len(), 9, "{problems:?}");
        assert!(problems[0].starts_with("line 2:"));
        assert!(problems.iter().any(|p| p.starts_with("line 8:")));
    }
}
