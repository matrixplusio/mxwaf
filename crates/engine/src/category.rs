//! Attack categories, and which layer decides each one.
//!
//! The semantic engine takes the Core Rule Set's injection rules over one
//! category at a time (docs/design/semantic-engine.md, sections 7 and 8). A
//! category whose source is [`Source::Semantic`] has its rules left out of
//! the evaluation, and the semantic layer's findings of its kinds decide it,
//! whatever the policy's `semantic` setting is for the other categories.
//! Every category starts on [`Source::Rules`], which is what the engine did
//! before categories had a source at all.

use crate::semantic::Kind;

/// An attack category, as the semantic engine's design lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Category {
    Sqli,
    Xss,
    CommandInjection,
    /// Path traversal and file inclusion, local and remote.
    PathTraversal,
    /// Template and expression injection, JNDI lookups among them.
    TemplateInjection,
    /// Code, serialized objects and reflection specific to PHP and Java.
    PhpJava,
    Nosql,
    Ssrf,
    Xxe,
    PrototypePollution,
    /// CR/LF in values, and request or response splitting.
    HeaderInjection,
    /// Method, protocol and multipart conformance. Not injection: taken over
    /// by strict checks in the protocol and parsing layers.
    Protocol,
    /// Scanners that name themselves.
    Scanner,
    SessionFixation,
}

/// Who decides a category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The rule set, as it always has.
    Rules,
    /// The semantic layer; the category's rules do not run.
    Semantic,
}

impl Category {
    pub const ALL: [Category; 14] = [
        Self::Sqli,
        Self::Xss,
        Self::CommandInjection,
        Self::PathTraversal,
        Self::TemplateInjection,
        Self::PhpJava,
        Self::Nosql,
        Self::Ssrf,
        Self::Xxe,
        Self::PrototypePollution,
        Self::HeaderInjection,
        Self::Protocol,
        Self::Scanner,
        Self::SessionFixation,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Sqli => "sqli",
            Self::Xss => "xss",
            Self::CommandInjection => "command-injection",
            Self::PathTraversal => "path-traversal",
            Self::TemplateInjection => "template-injection",
            Self::PhpJava => "php-java",
            Self::Nosql => "nosql",
            Self::Ssrf => "ssrf",
            Self::Xxe => "xxe",
            Self::PrototypePollution => "prototype-pollution",
            Self::HeaderInjection => "header-injection",
            Self::Protocol => "protocol",
            Self::Scanner => "scanner",
            Self::SessionFixation => "session-fixation",
        }
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|category| category.name() == name)
    }

    /// Inclusive id ranges of the Core Rule Set's rules for this category
    /// (v4, the ids are stable across its releases), down to single rules
    /// where a file is split: what a range leaves out of a file stays loaded
    /// when the category is switched, and a rule in no category (921200,
    /// LDAP) always does. Only detection rules:
    /// each file's paranoia-level rules (`9xx011`–`9xx018`) only skip within
    /// their own file and stay, so leaving a whole file's detection out does
    /// not leave its skip markers dangling. The split of 921, 934 and 944 is
    /// per rule, written out in docs/design/crs-coverage.md.
    pub fn rules(self) -> &'static [(u64, u64)] {
        match self {
            Self::Sqli => &[(942100, 942999)],
            Self::Xss => &[(941100, 941999)],
            Self::CommandInjection => &[(932100, 932999)],
            Self::PathTraversal => &[(930100, 930999), (931100, 931999)],
            // Node.js, Perl and Ruby injection, template injection, ORM lookup
            // operators; and Log4Shell's JNDI lookups from the Java file.
            Self::TemplateInjection => &[
                (934100, 934101),
                (934140, 934160),
                (934180, 934180),
                (934200, 934220),
                (944150, 944152),
            ],
            Self::PhpJava => &[(933100, 933999), (944100, 944149), (944153, 944999)],
            // 934170 is PHP's `data:` scheme, which the rule set tags as SSRF;
            // 921240 a `unix:` socket in the target, for mod_proxy.
            Self::Ssrf => &[
                (921240, 921240),
                (934110, 934120),
                (934170, 934170),
                (934190, 934190),
            ],
            Self::PrototypePollution => &[(934130, 934130)],
            // Request smuggling and splitting in values; 921140, CR/LF in the
            // headers themselves, is the protocol layer's.
            Self::HeaderInjection => &[(921110, 921130), (921150, 921160), (921190, 921190)],
            // 921's conformance rules: 921140, parameter pollution
            // (921170–921180, 921210–921220), Range (921230), old cookies
            // (921250), content types (921421–921422).
            Self::Protocol => &[
                (911100, 911999),
                (920100, 920999),
                (921140, 921140),
                (921170, 921180),
                (921210, 921230),
                (921250, 921999),
                (922100, 922999),
            ],
            Self::Scanner => &[(913100, 913999)],
            Self::SessionFixation => &[(943100, 943999)],
            Self::Nosql | Self::Xxe => &[],
        }
    }

    /// The category a rule id belongs to, if any.
    #[must_use]
    pub fn of(rule_id: u64) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|category| category.covers(rule_id))
    }

    /// Whether a rule with this id is one of the category's.
    #[must_use]
    pub fn covers(self, rule_id: u64) -> bool {
        self.rules()
            .iter()
            .any(|&(first, last)| (first..=last).contains(&rule_id))
    }

    /// The kinds of finding that decide this category when its source is
    /// [`Source::Semantic`], and that excluding one of its rules releases.
    /// Empty while no kind exists for it; a category whose kinds nothing
    /// reports yet cannot be switched either ([`Kind::produced`]).
    pub fn kinds(self) -> &'static [Kind] {
        match self {
            Self::Sqli => &[Kind::Sqli],
            Self::Xss => &[Kind::Xss],
            Self::CommandInjection => &[Kind::CommandInjection],
            Self::PathTraversal => &[Kind::PathTraversal, Kind::FileInclusion],
            Self::TemplateInjection => &[Kind::TemplateInjection],
            // From built-in checks, not analyzers of values.
            Self::Protocol => &[Kind::Protocol],
            Self::Scanner => &[Kind::Scanner],
            Self::SessionFixation => &[Kind::SessionFixation],
            Self::PhpJava
            | Self::Nosql
            | Self::Ssrf
            | Self::Xxe
            | Self::PrototypePollution
            | Self::HeaderInjection => &[],
        }
    }
}

/// The kinds decided by the semantic layer under `categories`, each once.
pub(crate) fn decided_kinds(categories: &[Category]) -> Vec<Kind> {
    let mut kinds = Vec::new();
    for kind in categories.iter().flat_map(|c| c.kinds()) {
        if !kinds.contains(kind) {
            kinds.push(*kind);
        }
    }
    kinds
}

/// Whether a kind among `decides` reads values: only then is what the
/// semantic layer's budget left out undecided for a switched category, and
/// only then must the layer run although the policy switches it off.
pub(crate) fn reads_values(decides: &[Kind]) -> bool {
    decides.iter().any(|kind| kind.reads_values())
}

/// What is wrong with a list of categories switched to the semantic layer.
pub(crate) fn problems(categories: &[Category]) -> Vec<String> {
    let mut problems = Vec::new();
    for (at, category) in categories.iter().enumerate() {
        if categories[..at].contains(category) {
            problems.push(format!(
                "category `{}` is given a source more than once",
                category.name()
            ));
        }
        // Its rules would stop and nothing would take their place.
        if !category.kinds().iter().any(|kind| kind.produced()) {
            problems.push(format!(
                "category `{}` has nothing to decide it yet; its source must be `rules`",
                category.name()
            ));
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for category in Category::ALL {
            assert_eq!(Category::from_name(category.name()), Some(category));
        }
        assert_eq!(Category::from_name("SQLI"), None);
        assert_eq!(Category::from_name(""), None);
    }

    #[test]
    fn no_rule_belongs_to_two_categories() {
        for (at, a) in Category::ALL.iter().enumerate() {
            for b in &Category::ALL[at + 1..] {
                for &(first, last) in a.rules() {
                    for &(other_first, other_last) in b.rules() {
                        assert!(
                            last < other_first || other_last < first,
                            "{} and {} overlap",
                            a.name(),
                            b.name()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn ranges_leave_the_skip_markers_and_the_blocking_rules_alone() {
        for category in Category::ALL {
            for &(first, last) in category.rules() {
                assert!(first <= last);
                assert!(
                    first % 1000 >= 100,
                    "{} takes a skip marker",
                    category.name()
                );
                assert!(!(949000..=949999).contains(&first));
                assert!(!(949000..=949999).contains(&last));
            }
        }
        assert!(Category::Sqli.covers(942100));
        assert!(!Category::Sqli.covers(942011));
        assert!(Category::TemplateInjection.covers(944151));
        assert!(!Category::PhpJava.covers(944151));
        assert!(Category::PhpJava.covers(944300));
        assert!(!Category::TemplateInjection.covers(934130));
        assert!(Category::PrototypePollution.covers(934130));
        assert!(!Category::HeaderInjection.covers(921200));
        // LDAP has no category yet, so it stays loaded whatever is switched.
        assert!(Category::ALL.iter().all(|c| !c.covers(921200)));
        assert!(Category::Protocol.covers(921140));
        assert!(!Category::Protocol.covers(921240));
        assert!(Category::Ssrf.covers(921240));
    }

    #[test]
    fn a_rule_releases_only_its_own_category() {
        use crate::semantic::released_by;
        assert_eq!(released_by(942100), [Kind::Sqli]);
        assert_eq!(released_by(932130), [Kind::CommandInjection]);
        // Tagged `attack-rce`, but Java, Node.js and response rules.
        assert!(released_by(944110).is_empty());
        assert_eq!(released_by(934100), [Kind::TemplateInjection]);
        assert!(released_by(955100).is_empty());
        // Tagged `attack-injection-java`, a PHP and Java rule.
        assert!(released_by(944140).is_empty());
        assert_eq!(released_by(944150), [Kind::TemplateInjection]);
        assert!(released_by(921200).is_empty());
        // Its kind exists and nothing reports it yet.
        assert!(released_by(920100).is_empty());
        assert!(released_by(949110).is_empty());
        for category in Category::ALL {
            for &(first, last) in category.rules() {
                for id in [first, last] {
                    assert_eq!(Category::of(id), Some(category));
                    let reported: Vec<Kind> = category
                        .kinds()
                        .iter()
                        .copied()
                        .filter(|kind| kind.produced())
                        .collect();
                    assert_eq!(released_by(id), reported);
                }
            }
        }
    }

    #[test]
    fn only_kinds_that_read_values_answer_for_the_budget() {
        assert!(!reads_values(&decided_kinds(&[Category::Protocol])));
        assert!(!reads_values(&decided_kinds(&[
            Category::Scanner,
            Category::SessionFixation
        ])));
        assert!(reads_values(&decided_kinds(&[
            Category::Protocol,
            Category::Xss
        ])));
        assert!(reads_values(&decided_kinds(&[Category::Sqli])));
        assert!(!reads_values(&[]));
    }

    #[test]
    fn a_category_without_an_analyzer_cannot_be_switched() {
        assert!(problems(&[Category::Sqli, Category::PathTraversal]).is_empty());
        assert_eq!(problems(&[Category::Ssrf]).len(), 1);
        // Its kind exists; nothing reports it yet.
        assert_eq!(problems(&[Category::Protocol]).len(), 1);
        assert_eq!(
            problems(&[Category::Scanner, Category::SessionFixation]).len(),
            2
        );
        assert_eq!(problems(&[Category::Xss, Category::Xss]).len(), 1);
        assert_eq!(
            decided_kinds(&[Category::PathTraversal, Category::Sqli]),
            vec![Kind::PathTraversal, Kind::FileInclusion, Kind::Sqli]
        );
    }
}
