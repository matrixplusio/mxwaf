//! Syntax tree produced by the parser.

/// The result of parsing one configuration file.
#[derive(Debug, Default)]
pub struct ParsedFile {
    /// Directives in file order. Chained rules are nested under their head rule.
    pub directives: Vec<Directive>,
    /// Everything the parser could not understand or did not recognise.
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Directive {
    /// `SecRule` or `SecAction`.
    Rule(Rule),
    /// `SecMarker`: a jump target for `skipAfter`.
    Marker { line: u32, label: String },
    /// `SecDefaultAction`.
    DefaultAction { line: u32, actions: Vec<Action> },
    /// `SecRuleUpdateTargetById`, `…ByTag`, `…ByMsg`: changes what existing rules inspect.
    UpdateTarget {
        line: u32,
        rules: RuleSelector,
        /// Targets to add, or to remove when marked `exclude`.
        variables: Vec<VariableSpec>,
        /// With a third argument, the targets that `variables` replace.
        replaced: Vec<VariableSpec>,
    },
    /// `SecRuleUpdateActionById`.
    UpdateAction {
        line: u32,
        id: u64,
        actions: Vec<Action>,
    },
    /// Any other known directive, kept verbatim for the configuration layer.
    Other {
        line: u32,
        name: String,
        args: Vec<String>,
    },
}

/// Which existing rules a directive applies to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSelector {
    /// An id or an inclusive id range.
    Ids {
        first: u64,
        last: u64,
    },
    Tag(String),
    Msg(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Line of the directive keyword in the source file (1-based).
    pub line: u32,
    /// Empty for `SecAction`.
    pub variables: Vec<VariableSpec>,
    /// `None` for `SecAction`, which always matches.
    pub operator: Option<OperatorSpec>,
    pub actions: Vec<Action>,
    /// The rules chained after this one, in order. Only a chain head has any.
    pub chain: Vec<Rule>,
}

impl Rule {
    /// Value of the first action with this name, if the action is present and has a value.
    pub fn action_value(&self, name: &str) -> Option<&str> {
        self.actions
            .iter()
            .find(|a| a.name == name)
            .and_then(|a| a.value.as_deref())
    }

    pub fn has_action(&self, name: &str) -> bool {
        self.actions.iter().any(|a| a.name == name)
    }

    /// The rule id, if `id` is present and is a plain decimal number.
    pub fn id(&self) -> Option<u64> {
        parse_id(self.action_value("id")?)
    }
}

/// Parses a rule id: decimal digits only, so that `+5` or `0x10` are not accepted as ids.
pub(super) fn parse_id(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariableSpec {
    /// Canonical upper-case name, e.g. `REQUEST_HEADERS`.
    pub name: String,
    pub selector: Option<Selector>,
    /// `!NAME:key` removes a member from the targets of the rule.
    pub exclude: bool,
    /// `&NAME` evaluates to the number of members instead of their values.
    pub count: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    /// `NAME:key`
    Key(String),
    /// `NAME:/pattern/`
    Regex(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorSpec {
    /// Canonical name without the `@`, e.g. `rx`.
    pub name: String,
    pub argument: String,
    pub negated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    /// Canonical name, e.g. `setvar`, `t`, `multiMatch`.
    pub name: String,
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub line: u32,
    pub kind: DiagnosticKind,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiagnosticKind {
    /// The text is not valid SecLang.
    Syntax,
    UnknownDirective,
    UnknownVariable,
    UnknownOperator,
    UnknownAction,
    UnknownTransformation,
    /// `phase:` is not 1–5 or a phase name.
    InvalidPhase,
    /// An action is missing its value, has one it must not have, has a value
    /// outside the allowed set, or is repeated where only one is meaningful.
    InvalidAction,
    /// The operator is empty, lacks a required argument, or is written in a
    /// way that implementations read differently.
    InvalidOperator,
    /// A chained rule carries something only the first rule of a chain may have.
    InvalidChainLink,
    /// A rule ends with `chain` but no rule follows it.
    DanglingChain,
    /// A stand-alone rule or chain head has no usable `id`.
    MissingId,
}
