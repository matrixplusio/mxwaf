//! Turns rule files into a rule set the engine can run.
//!
//! Loading is where "the rule was written" and "the rule is enforced" can
//! drift apart, so it follows three rules:
//!
//! * A file with parser diagnostics, a duplicate id, a jump to a marker that
//!   does not exist or a default action the engine cannot honour fails the
//!   whole load. The caller keeps running the previous rule set.
//! * A rule that needs something the engine does not implement yet is left
//!   out and listed in the [`LoadReport`] with every reason. It is never run
//!   in part: a chain with one link skipped would match far too often, and a
//!   rule with one variable dropped would match too rarely.
//! * A directive the engine does not act on is listed in the report too.
//!
//! Not produced yet, and therefore accepted without effect: the audit log
//! (`auditlog`, `noauditlog`, `ctl:auditEngine`, `ctl:auditLogParts`) and the
//! rule metadata that only it prints (`ver`, `rev`, `maturity`, `accuracy`).

use std::collections::{BTreeMap, HashMap};

use regex::bytes::Regex;

use crate::operator::{compile_regex, Anchors, Op, Operator};
use crate::seclang::{self, Action, Directive, Rule, RuleSelector, Selector, VariableSpec};
use crate::template::{Piece, Template};
use crate::transform::Transform;
use crate::variables::Variable;

/// One rule file: a name for messages and its text.
#[derive(Debug, Clone, Copy)]
pub struct SourceFile<'a> {
    pub name: &'a str,
    pub text: &'a str,
}

/// A file that rules refer to by name, such as a phrase list.
#[derive(Debug, Clone, Copy)]
pub struct DataFile<'a> {
    pub name: &'a str,
    pub content: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadError {
    pub file: String,
    pub line: u32,
    pub message: String,
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}: {}", self.file, self.line, self.message)
    }
}

/// A rule that was loaded but will not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedRule {
    pub file: String,
    pub line: u32,
    pub id: u64,
    pub reasons: Vec<String>,
}

/// A directive that was read and has no effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoredDirective {
    pub file: String,
    pub line: u32,
    pub name: String,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct LoadReport {
    pub unsupported: Vec<UnsupportedRule>,
    pub ignored: Vec<IgnoredDirective>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineMode {
    /// Rules run and disruptive actions are carried out.
    On,
    /// Rules run and matches are recorded; nothing is blocked.
    DetectionOnly,
    Off,
}

/// Which members of a collection a target means.
#[derive(Debug, Clone)]
pub(crate) enum Member {
    /// Lower-case; member names are compared without regard to ASCII case.
    Key(String),
    /// Matched against the member name, also without regard to ASCII case.
    Pattern(Regex),
}

#[derive(Debug, Clone)]
pub(crate) struct Target {
    pub(crate) var: Variable,
    pub(crate) member: Option<Member>,
    pub(crate) count: bool,
}

#[derive(Debug, Clone)]
pub(crate) enum SetValue {
    Set(Template),
    Add(Template),
    Subtract(Template),
    Unset,
}

#[derive(Debug, Clone)]
pub(crate) struct SetVar {
    pub(crate) name: Template,
    pub(crate) value: SetValue,
}

#[derive(Debug, Clone)]
pub(crate) enum RuleRef {
    Ids(u64, u64),
    Tag(String),
}

#[derive(Debug, Clone)]
pub(crate) enum Ctl {
    RuleEngine(EngineMode),
    RemoveRules(RuleRef),
    RemoveTarget(RuleRef, Target),
    /// Read a body whose type selects no parser as a form.
    FormBody,
    /// Accepted, with nothing to do (see the module documentation).
    Nothing,
}

/// The head of a rule or one rule chained after it.
#[derive(Debug, Clone)]
pub(crate) struct Link {
    pub(crate) targets: Vec<Target>,
    pub(crate) excludes: Vec<Target>,
    /// `None` for `SecAction`, which always matches.
    pub(crate) operator: Option<Operator>,
    pub(crate) transforms: Vec<Transform>,
    /// The same number for every link with the same `transforms`, so that a
    /// value can keep each chain's result for every rule that applies it.
    /// Given when the rule set is compiled; a link without one keeps none.
    pub(crate) chain: Option<usize>,
    pub(crate) multi_match: bool,
    /// Store what the operator captured in `TX:0` to `TX:9`.
    pub(crate) capture: bool,
    pub(crate) setvars: Vec<SetVar>,
    pub(crate) ctls: Vec<Ctl>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AllowScope {
    Transaction,
    Phase,
    Request,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Disruptive {
    Pass,
    Deny,
    Allow(AllowScope),
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledRule {
    pub(crate) id: u64,
    pub(crate) phase: u8,
    /// The head first, then the chained rules; all must match.
    pub(crate) links: Vec<Link>,
    pub(crate) disruptive: Disruptive,
    pub(crate) status: u16,
    pub(crate) skip: u32,
    pub(crate) skip_after: Option<String>,
    pub(crate) msg: Option<Template>,
    pub(crate) logdata: Option<Template>,
    pub(crate) severity: Option<u8>,
    pub(crate) tags: Vec<String>,
    pub(crate) log: bool,
    /// Removed by `SecRuleRemoveById` after it was defined.
    pub(crate) removed: bool,
}

impl CompiledRule {
    /// Reads nothing but `TX` variables, or nothing at all. A judgement from
    /// the rule's form alone: a detection rule that only tests variables
    /// other rules set counts as control too, and a scoring rule that tests
    /// something in the request does not.
    fn is_control(&self) -> bool {
        self.links.iter().all(|link| {
            link.operator.is_none() || link.targets.iter().all(|target| target.var == Variable::Tx)
        })
    }
}

/// One loaded rule, as far as a policy can refer to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleInfo {
    pub id: u64,
    pub phase: u8,
    pub tags: Vec<String>,
    pub severity: Option<u8>,
    /// The rule can end a request.
    pub blocks: bool,
    /// The rule looks at nothing in the request or the response: it sets
    /// variables, adds up scores or steers evaluation. Excluding it changes
    /// what other rules do.
    pub control: bool,
    /// The rule carries a `ctl` action that changes how the request is
    /// processed: how its body is parsed, the engine mode, which rules or
    /// values the other rules see. A rule can look at the request and still
    /// do this (CRS 901350 has the body read as a form), so excluding it may
    /// change what is inspected even though it is not `control`.
    pub steers: bool,
    /// The rule asks for its matches to be logged.
    pub logs: bool,
    /// Switched off by a later directive in the rule files.
    pub removed: bool,
}

#[derive(Debug, Clone)]
pub(crate) enum Item {
    Rule(usize),
    /// Keeps the place of a rule that cannot run, so that `skip:N` on an
    /// earlier rule still counts it.
    Unsupported {
        phase: u8,
    },
    Marker(String),
}

#[derive(Debug)]
pub struct RuleSet {
    pub(crate) items: Vec<Item>,
    pub(crate) rules: Vec<CompiledRule>,
    pub(crate) engine: EngineMode,
    report: LoadReport,
    /// A rule of the response or logging phases may read the request body
    /// or what was parsed from it ([`RuleSet::reads_request_body_late`]).
    late_body: bool,
}

#[derive(Debug, Clone)]
struct DefaultAction {
    disruptive: Disruptive,
    status: u16,
    transforms: Vec<Transform>,
    log: bool,
}

struct Compiler<'a> {
    data: &'a [DataFile<'a>],
    file: String,
    /// Indexed by phase - 1.
    defaults: Vec<DefaultAction>,
    items: Vec<Item>,
    rules: Vec<CompiledRule>,
    /// Every id seen; `None` for a rule that cannot run.
    ids: BTreeMap<u64, Option<usize>>,
    /// Position in `items`, label, and where the jump was written.
    jumps: Vec<(usize, String, String, u32)>,
    engine: EngineMode,
    report: LoadReport,
    errors: Vec<LoadError>,
}

const SEVERITIES: [&str; 8] = [
    "EMERGENCY",
    "ALERT",
    "CRITICAL",
    "ERROR",
    "WARNING",
    "NOTICE",
    "INFO",
    "DEBUG",
];

fn decimal<T: std::str::FromStr>(text: &str) -> Option<T> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

fn id_range(text: &str) -> Option<(u64, u64)> {
    let (first, last) = match text.split_once('-') {
        Some((first, last)) => (decimal(first)?, decimal(last)?),
        None => (decimal(text)?, decimal(text)?),
    };
    (first <= last).then_some((first, last))
}

fn phase_number(value: &str) -> Option<u8> {
    match value.to_ascii_lowercase().as_str() {
        "request" => Some(2),
        "response" => Some(4),
        "logging" => Some(5),
        other => decimal(other).filter(|phase| (1..=5).contains(phase)),
    }
}

fn phase_of(actions: &[Action]) -> Result<u8, String> {
    match actions.iter().find(|action| action.name == "phase") {
        // The language's default when a rule names no phase.
        None => Ok(2),
        Some(action) => action
            .value
            .as_deref()
            .and_then(phase_number)
            .ok_or_else(|| "invalid phase".to_string()),
    }
}

fn target(spec: &VariableSpec) -> Result<Target, String> {
    let var = Variable::from_name(&spec.name)
        .ok_or_else(|| format!("variable `{}` is not implemented", spec.name))?;
    let member = match &spec.selector {
        None => None,
        Some(_) if !var.is_collection() => {
            return Err(format!(
                "`{}` is not a collection and takes no selector",
                spec.name
            ));
        }
        Some(Selector::Key(key)) => Some(Member::Key(key.to_ascii_lowercase())),
        Some(Selector::Regex(pattern)) => Some(Member::Pattern(
            // Leaving a member out is the "this is fine" direction.
            compile_regex(
                pattern,
                true,
                if spec.exclude {
                    Anchors::Ends
                } else {
                    Anchors::Lines
                },
            )
            .map_err(|reason| format!("selector of `{}`: {reason}", spec.name))?,
        )),
    };
    if var == Variable::Xml
        && !matches!(&member, Some(Member::Key(path)) if path == "/*" || path == "//@*")
    {
        // Offering no value for an expression the engine cannot evaluate
        // would make the rule look as if it inspected something.
        return Err("`XML` supports the expressions `/*` and `//@*` only".to_string());
    }
    if spec.count && spec.exclude {
        return Err(format!("`{}` is both counted and excluded", spec.name));
    }
    Ok(Target {
        var,
        member,
        count: spec.count,
    })
}

/// The target a policy's exclusion names: one member, by name, of one of
/// [`crate::waf::EXCLUDABLE_COLLECTIONS`]. `None` for anything else.
pub(crate) fn excluded_target(collection: &str, name: &str) -> Option<Target> {
    if name.is_empty() || !crate::waf::EXCLUDABLE_COLLECTIONS.contains(&collection) {
        return None;
    }
    target(&VariableSpec {
        name: collection.to_string(),
        selector: Some(Selector::Key(name.to_string())),
        exclude: true,
        count: false,
    })
    .ok()
}

/// `NAME` or `NAME:key`, as written after the `;` of a `ctl` action.
fn ctl_target(text: &str) -> Result<Target, String> {
    let (name, selector) = match text.split_once(':') {
        Some((name, key)) if key.starts_with('/') => {
            match key[1..]
                .strip_suffix('/')
                .filter(|pattern| !pattern.is_empty())
            {
                Some(pattern) => (name, Some(Selector::Regex(pattern.to_string()))),
                None => return Err(format!("unclosed pattern in `{text}`")),
            }
        }
        Some((name, key)) if !key.is_empty() => (name, Some(Selector::Key(key.to_string()))),
        Some(_) => return Err(format!("empty selector in `{text}`")),
        None => (text, None),
    };
    target(&VariableSpec {
        name: name.to_string(),
        selector,
        exclude: true,
        count: false,
    })
}

fn engine_mode(value: &str) -> Option<EngineMode> {
    match value.to_ascii_lowercase().as_str() {
        "on" => Some(EngineMode::On),
        "off" => Some(EngineMode::Off),
        "detectiononly" => Some(EngineMode::DetectionOnly),
        _ => None,
    }
}

fn ctl(value: &str) -> Result<Ctl, String> {
    let (setting, value) = value
        .split_once('=')
        .ok_or_else(|| format!("`ctl:{value}` has no value"))?;
    let invalid = || format!("invalid value in `ctl:{setting}={value}`");
    let with_target = |rules: RuleRef, target_text: &str| {
        ctl_target(target_text).map(|target| Ctl::RemoveTarget(rules, target))
    };
    match setting.to_ascii_lowercase().as_str() {
        "ruleengine" => engine_mode(value).map(Ctl::RuleEngine).ok_or_else(invalid),
        "ruleremovebyid" => id_range(value)
            .map(|(first, last)| Ctl::RemoveRules(RuleRef::Ids(first, last)))
            .ok_or_else(invalid),
        "ruleremovebytag" if !value.is_empty() => {
            Ok(Ctl::RemoveRules(RuleRef::Tag(value.to_string())))
        }
        "ruleremovetargetbyid" => {
            let (ids, target_text) = value.split_once(';').ok_or_else(invalid)?;
            let (first, last) = id_range(ids).ok_or_else(invalid)?;
            with_target(RuleRef::Ids(first, last), target_text)
        }
        "ruleremovetargetbytag" => match value.split_once(';') {
            Some((tag, target_text)) if !tag.is_empty() => {
                with_target(RuleRef::Tag(tag.to_string()), target_text)
            }
            _ => Err(invalid()),
        },
        // The request body is always available to rules, so there is nothing to force.
        "auditengine" | "auditlogparts" | "forcerequestbodyvariable" => Ok(Ctl::Nothing),
        // What the rule set uses to have bodies of unknown types inspected
        // at all: their fields then exist for the rules that read arguments.
        "requestbodyprocessor" if value.eq_ignore_ascii_case("urlencoded") => Ok(Ctl::FormBody),
        // For the structured formats the engine picks the parser from the
        // media type itself, whatever a rule asks for here.
        "requestbodyprocessor"
            if ["json", "xml", "multipart"].contains(&value.to_ascii_lowercase().as_str()) =>
        {
            Ok(Ctl::Nothing)
        }
        _ => Err(format!("`ctl:{setting}` is not implemented")),
    }
}

fn setvar(value: &str) -> Result<SetVar, String> {
    let (unset, body) = match value.strip_prefix('!') {
        Some(body) => (true, body),
        None => (false, value),
    };
    let (variable, assigned) = match body.split_once('=') {
        Some((variable, assigned)) => (variable, Some(assigned)),
        None => (body, None),
    };
    let name = match variable.split_once('.') {
        Some((collection, name)) if collection.eq_ignore_ascii_case("tx") && !name.is_empty() => {
            Template::parse(name)?
        }
        _ => return Err(format!("`setvar:{value}` does not set a TX variable")),
    };
    let value = match (unset, assigned) {
        (true, None) => SetValue::Unset,
        (true, Some(_)) => return Err(format!("`setvar:{value}` both unsets and assigns")),
        (false, None) => SetValue::Set(Template::literal("1")),
        (false, Some(text)) => match text.as_bytes().first() {
            Some(b'+') => SetValue::Add(Template::parse(&text[1..])?),
            Some(b'-') => SetValue::Subtract(Template::parse(&text[1..])?),
            _ => SetValue::Set(Template::parse(text)?),
        },
    };
    Ok(SetVar { name, value })
}

impl<'a> Compiler<'a> {
    fn error(&mut self, line: u32, message: impl Into<String>) {
        self.errors.push(LoadError {
            file: self.file.clone(),
            line,
            message: message.into(),
        });
    }

    fn ignore(&mut self, line: u32, name: &str, reason: impl Into<String>) {
        self.report.ignored.push(IgnoredDirective {
            file: self.file.clone(),
            line,
            name: name.to_string(),
            reason: reason.into(),
        });
    }

    fn data_file(&self, name: &str) -> Option<Vec<u8>> {
        // Rules name the file relative to their own directory; only the last
        // component is compared, and an ambiguous name is not resolved.
        let base = |path: &'a str| path.rsplit(['/', '\\']).next().unwrap_or(path);
        let mut found = self.data.iter().filter(|file| base(file.name) == name);
        match (found.next(), found.next()) {
            (Some(file), None) => Some(file.content.to_vec()),
            _ => None,
        }
    }

    fn directive(&mut self, directive: &Directive) {
        match directive {
            Directive::Rule(rule) => self.rule(rule),
            Directive::Marker { label, .. } => self.items.push(Item::Marker(label.clone())),
            Directive::DefaultAction { line, actions } => self.default_action(*line, actions),
            Directive::UpdateTarget {
                line,
                rules,
                variables,
                replaced,
            } => self.update_target(*line, rules, variables, replaced),
            Directive::UpdateAction { line, .. } => {
                self.ignore(*line, "SecRuleUpdateActionById", "not implemented");
            }
            Directive::Other { line, name, args } => self.other(*line, name, args),
        }
    }

    fn rule(&mut self, rule: &Rule) {
        let Some(id) = rule.id() else {
            return self.error(rule.line, "rule has no id");
        };
        if self.ids.contains_key(&id) {
            return self.error(rule.line, format!("rule id {id} is already defined"));
        }
        let phase = match phase_of(&rule.actions) {
            Ok(phase) => phase,
            Err(message) => return self.error(rule.line, message),
        };
        match self.compile_rule(rule, id, phase) {
            Ok(compiled) => {
                if let Some(label) = &compiled.skip_after {
                    self.jumps.push((
                        self.items.len(),
                        label.clone(),
                        self.file.clone(),
                        rule.line,
                    ));
                }
                self.ids.insert(id, Some(self.rules.len()));
                self.items.push(Item::Rule(self.rules.len()));
                self.rules.push(compiled);
            }
            Err(reasons) => {
                self.ids.insert(id, None);
                self.items.push(Item::Unsupported { phase });
                self.report.unsupported.push(UnsupportedRule {
                    file: self.file.clone(),
                    line: rule.line,
                    id,
                    reasons,
                });
            }
        }
    }

    fn compile_rule(&self, rule: &Rule, id: u64, phase: u8) -> Result<CompiledRule, Vec<String>> {
        let default = &self.defaults[usize::from(phase) - 1];
        let mut reasons = Vec::new();
        let mut compiled = CompiledRule {
            id,
            phase,
            links: Vec::new(),
            disruptive: default.disruptive,
            status: default.status,
            skip: 0,
            skip_after: None,
            msg: None,
            logdata: None,
            severity: None,
            tags: Vec::new(),
            log: default.log,
            removed: false,
        };
        for (index, link) in std::iter::once(rule).chain(&rule.chain).enumerate() {
            let link = self.link(link, index == 0, default, &mut compiled, &mut reasons);
            compiled.links.push(link);
        }
        if reasons.is_empty() {
            Ok(compiled)
        } else {
            reasons.dedup();
            Err(reasons)
        }
    }

    fn link(
        &self,
        rule: &Rule,
        head: bool,
        default: &DefaultAction,
        compiled: &mut CompiledRule,
        reasons: &mut Vec<String>,
    ) -> Link {
        let mut link = Link {
            targets: Vec::new(),
            excludes: Vec::new(),
            operator: None,
            transforms: default.transforms.clone(),
            chain: None,
            multi_match: false,
            capture: false,
            setvars: Vec::new(),
            ctls: Vec::new(),
        };
        for spec in &rule.variables {
            match target(spec) {
                Ok(target) if spec.exclude => link.excludes.push(target),
                Ok(target) => link.targets.push(target),
                Err(reason) => reasons.push(reason),
            }
        }
        if let Some(spec) = &rule.operator {
            match Op::compile(&spec.name, &spec.argument, spec.negated, &|name| {
                self.data_file(name)
            }) {
                Ok(op) => {
                    link.operator = Some(Operator {
                        op,
                        negated: spec.negated,
                    });
                }
                Err(reason) => reasons.push(reason),
            }
            if rule.variables.iter().all(|spec| spec.exclude) {
                reasons.push("the rule lists nothing to inspect, only exclusions".to_string());
            }
        }

        for action in &rule.actions {
            let value = action.value.as_deref().unwrap_or_default();
            let mut fail = |reason: String| reasons.push(reason);
            let head_only = matches!(
                action.name.as_str(),
                "msg"
                    | "logdata"
                    | "severity"
                    | "tag"
                    | "status"
                    | "skip"
                    | "skipAfter"
                    | "log"
                    | "nolog"
                    | "pass"
                    | "block"
                    | "deny"
                    | "drop"
                    | "allow"
            );
            if head_only && !head {
                fail(format!(
                    "`{}` on a chained rule is not implemented",
                    action.name
                ));
                continue;
            }
            match action.name.as_str() {
                "id" | "phase" | "chain" => {}
                "ver" | "rev" | "maturity" | "accuracy" | "auditlog" | "noauditlog" => {}
                "log" => compiled.log = true,
                "nolog" => compiled.log = false,
                "pass" => compiled.disruptive = Disruptive::Pass,
                "deny" | "drop" => compiled.disruptive = Disruptive::Deny,
                "block" => compiled.disruptive = default.disruptive,
                "allow" => match value.to_ascii_lowercase().as_str() {
                    "" => compiled.disruptive = Disruptive::Allow(AllowScope::Transaction),
                    "phase" => compiled.disruptive = Disruptive::Allow(AllowScope::Phase),
                    "request" => compiled.disruptive = Disruptive::Allow(AllowScope::Request),
                    _ => fail(format!("`allow:{value}` is not a known scope")),
                },
                "status" => match decimal::<u16>(value).filter(|s| (100..=599).contains(s)) {
                    Some(status) => compiled.status = status,
                    None => fail(format!("invalid status `{value}`")),
                },
                "severity" => {
                    let number = SEVERITIES
                        .iter()
                        .position(|name| name.eq_ignore_ascii_case(value))
                        .or_else(|| decimal::<usize>(value).filter(|n| *n < SEVERITIES.len()));
                    match number.and_then(|n| u8::try_from(n).ok()) {
                        Some(severity) => compiled.severity = Some(severity),
                        None => fail(format!("invalid severity `{value}`")),
                    }
                }
                "msg" => match Template::parse(value) {
                    Ok(template) => compiled.msg = Some(template),
                    Err(reason) => fail(reason),
                },
                "logdata" => match Template::parse(value) {
                    Ok(template) => compiled.logdata = Some(template),
                    Err(reason) => fail(reason),
                },
                "tag" => compiled.tags.push(value.to_string()),
                "skip" => match decimal::<u32>(value) {
                    Some(count) => compiled.skip = count,
                    None => fail(format!("invalid skip count `{value}`")),
                },
                "skipAfter" => compiled.skip_after = Some(value.to_string()),
                "multiMatch" => link.multi_match = true,
                // With an operator that captures nothing, the slots are
                // still cleared on a match (see the evaluation), so the rule
                // is safe to run.
                "capture" => link.capture = true,
                "t" if value.eq_ignore_ascii_case("none") => link.transforms.clear(),
                "t" => match Transform::from_name(value) {
                    Some(transform) => link.transforms.push(transform),
                    None => fail(format!("transformation `{value}` is not implemented")),
                },
                "setvar" => match setvar(value) {
                    Ok(setvar) => link.setvars.push(setvar),
                    Err(reason) => fail(reason),
                },
                "ctl" => match ctl(value) {
                    Ok(ctl) => link.ctls.push(ctl),
                    Err(reason) => fail(reason),
                },
                other => fail(format!("action `{other}` is not implemented")),
            }
        }
        link
    }

    fn default_action(&mut self, line: u32, actions: &[Action]) {
        let phase = match phase_of(actions) {
            Ok(phase) => phase,
            Err(message) => return self.error(line, message),
        };
        let mut default = DefaultAction {
            disruptive: Disruptive::Pass,
            status: 403,
            transforms: Vec::new(),
            log: true,
        };
        for action in actions {
            let value = action.value.as_deref().unwrap_or_default();
            match action.name.as_str() {
                "phase" | "auditlog" | "noauditlog" => {}
                "log" => default.log = true,
                "nolog" => default.log = false,
                "pass" => default.disruptive = Disruptive::Pass,
                "deny" | "drop" => default.disruptive = Disruptive::Deny,
                "status" => match decimal::<u16>(value).filter(|s| (100..=599).contains(s)) {
                    Some(status) => default.status = status,
                    None => return self.error(line, format!("invalid status `{value}`")),
                },
                "t" if value.eq_ignore_ascii_case("none") => default.transforms.clear(),
                "t" => match Transform::from_name(value) {
                    Some(transform) => default.transforms.push(transform),
                    None => {
                        let message = format!("transformation `{value}` is not implemented");
                        return self.error(line, message);
                    }
                },
                // Every later rule of the phase inherits this line; dropping
                // one action from it would change all of them at once.
                other => {
                    let message = format!("`{other}` in SecDefaultAction is not implemented");
                    return self.error(line, message);
                }
            }
        }
        self.defaults[usize::from(phase) - 1] = default;
    }

    fn update_target(
        &mut self,
        line: u32,
        selector: &RuleSelector,
        variables: &[VariableSpec],
        replaced: &[VariableSpec],
    ) {
        const NAME: &str = "SecRuleUpdateTarget";
        if !replaced.is_empty() {
            return self.ignore(line, NAME, "replacing targets is not implemented");
        }
        let targets: Result<Vec<(Target, bool)>, String> = variables
            .iter()
            .map(|spec| target(spec).map(|target| (target, spec.exclude)))
            .collect();
        let targets = match targets {
            Ok(targets) => targets,
            Err(reason) => return self.ignore(line, NAME, reason),
        };
        let indexes: Vec<usize> = match selector {
            RuleSelector::Ids { first, last } => {
                let known: Vec<Option<usize>> = self
                    .ids
                    .range(first..=last)
                    .map(|(_, slot)| *slot)
                    .collect();
                if known.is_empty() {
                    return self.error(
                        line,
                        format!("no rule with id {first}-{last} is defined yet"),
                    );
                }
                known.into_iter().flatten().collect()
            }
            RuleSelector::Tag(tag) => (0..self.rules.len())
                .filter(|&index| self.rules[index].tags.iter().any(|t| t == tag))
                .collect(),
            RuleSelector::Msg(_) => {
                return self.ignore(line, NAME, "selecting rules by message is not implemented");
            }
        };
        for index in indexes {
            let head = &mut self.rules[index].links[0];
            for (target, exclude) in &targets {
                if *exclude {
                    head.excludes.push(target.clone());
                } else {
                    head.targets.push(target.clone());
                }
            }
        }
    }

    fn other(&mut self, line: u32, name: &str, args: &[String]) {
        match name.to_ascii_lowercase().as_str() {
            "seccomponentsignature" => {}
            "secruleengine" => match args {
                [value] if engine_mode(value).is_some() => {
                    self.engine = engine_mode(value).unwrap_or(self.engine);
                }
                _ => self.error(line, "SecRuleEngine takes On, Off or DetectionOnly"),
            },
            "secruleremovebyid" => {
                let ranges: Option<Vec<(u64, u64)>> = args
                    .iter()
                    .flat_map(|arg| arg.split([' ', '\t']).filter(|part| !part.is_empty()))
                    .map(id_range)
                    .collect();
                match ranges {
                    Some(ranges) if !ranges.is_empty() => {
                        for rule in &mut self.rules {
                            if ranges.iter().any(|&(a, b)| (a..=b).contains(&rule.id)) {
                                rule.removed = true;
                            }
                        }
                    }
                    _ => self.error(line, "SecRuleRemoveById takes rule ids or id ranges"),
                }
            }
            _ => self.ignore(line, name, "not implemented"),
        }
    }

    /// `skipAfter` to a label that never comes skips the rest of the phase,
    /// so a typo in a label would switch off every rule after it.
    fn check_jumps(&mut self) {
        let missing: Vec<LoadError> = self
            .jumps
            .iter()
            .filter(|(position, label, ..)| {
                !self.items[*position..]
                    .iter()
                    .any(|item| matches!(item, Item::Marker(marker) if marker == label))
            })
            .map(|(_, label, file, line)| LoadError {
                file: file.clone(),
                line: *line,
                message: format!("skipAfter target `{label}` is not defined after this rule"),
            })
            .collect();
        self.errors.extend(missing);
    }
}

impl RuleSet {
    /// Parses and compiles `sources` in order.
    ///
    /// On error nothing is returned: a rule set is either loaded as a whole or
    /// not at all. On success, check [`RuleSet::report`] for what will not run.
    pub fn compile(
        sources: &[SourceFile<'_>],
        data: &[DataFile<'_>],
    ) -> Result<Self, Vec<LoadError>> {
        let default = DefaultAction {
            disruptive: Disruptive::Pass,
            status: 403,
            transforms: Vec::new(),
            log: true,
        };
        let mut compiler = Compiler {
            data,
            file: String::new(),
            defaults: vec![default; 5],
            items: Vec::new(),
            rules: Vec::new(),
            ids: BTreeMap::new(),
            jumps: Vec::new(),
            engine: EngineMode::On,
            report: LoadReport::default(),
            errors: Vec::new(),
        };
        for source in sources {
            compiler.file = source.name.to_string();
            let parsed = seclang::parse(source.text);
            for diagnostic in &parsed.diagnostics {
                compiler.error(diagnostic.line, diagnostic.message.clone());
            }
            if parsed.diagnostics.is_empty() {
                for directive in &parsed.directives {
                    compiler.directive(directive);
                }
            }
        }
        compiler.check_jumps();
        if !compiler.errors.is_empty() {
            return Err(compiler.errors);
        }
        let mut chains: HashMap<Vec<Transform>, usize> = HashMap::new();
        for rule in &mut compiler.rules {
            for link in &mut rule.links {
                let next = chains.len();
                link.chain = Some(*chains.entry(link.transforms.clone()).or_insert(next));
            }
        }
        let late_body = reads_body_late(&compiler.rules);
        Ok(Self {
            items: compiler.items,
            rules: compiler.rules,
            engine: compiler.engine,
            report: compiler.report,
            late_body,
        })
    }

    /// Whether a rule of the response or logging phases (3 to 5) may read
    /// the request body or what was parsed from it: a target, a macro in an
    /// operator, a message or a variable it sets, or a `ctl` that reads the
    /// body. Anything not known not to counts as reading. Without one, the
    /// body and what was parsed from it can be let go once the request is
    /// decided ([`crate::ResponseInspection::release_request_body`]).
    pub fn reads_request_body_late(&self) -> bool {
        self.late_body
    }

    /// The mode the rule files configured. `Off` means nothing is evaluated.
    pub fn mode(&self) -> EngineMode {
        self.engine
    }

    /// What was loaded but has no effect.
    #[must_use]
    pub fn report(&self) -> &LoadReport {
        &self.report
    }

    /// Ids, within `ranges`, of rules that can end a request. Leaving one of
    /// them out is how a route ends up with detection and no enforcement.
    pub(crate) fn denying_rules_in(&self, ranges: &[(u64, u64)]) -> Vec<u64> {
        self.rules
            .iter()
            .filter(|rule| !rule.removed && rule.disruptive == Disruptive::Deny)
            .map(|rule| rule.id)
            .filter(|id| {
                ranges
                    .iter()
                    .any(|&(first, last)| (first..=last).contains(id))
            })
            .collect()
    }

    /// Every rule that was loaded and can run, in file order, described for
    /// whoever writes policies against this rule set. Rules that cannot run
    /// are in [`RuleSet::report`].
    #[must_use]
    pub fn inventory(&self) -> Vec<RuleInfo> {
        self.rules
            .iter()
            .map(|rule| RuleInfo {
                id: rule.id,
                phase: rule.phase,
                tags: rule.tags.clone(),
                severity: rule.severity,
                blocks: rule.disruptive == Disruptive::Deny,
                control: rule.is_control(),
                steers: rule
                    .links
                    .iter()
                    .any(|link| link.ctls.iter().any(|ctl| !matches!(ctl, Ctl::Nothing))),
                logs: rule.log,
                removed: rule.removed,
            })
            .collect()
    }

    /// Ids, within `ranges`, of rules that look at nothing in the request
    /// and exist to set variables or steer evaluation. The rule set's
    /// blocking decision is made of such rules: leaving out the ones that
    /// add up the score switches blocking off as surely as leaving out the
    /// rule that denies.
    /// Rules in `ranges` that can end a request or carry a `ctl` action:
    /// what they see decides more than their own findings.
    pub(crate) fn blocking_or_steering_rules_in(&self, ranges: &[(u64, u64)]) -> Vec<u64> {
        self.rules
            .iter()
            .filter(|rule| {
                !rule.removed
                    && (rule.disruptive == Disruptive::Deny
                        || rule
                            .links
                            .iter()
                            .any(|link| link.ctls.iter().any(|ctl| !matches!(ctl, Ctl::Nothing))))
            })
            .map(|rule| rule.id)
            .filter(|id| {
                ranges
                    .iter()
                    .any(|&(first, last)| (first..=last).contains(id))
            })
            .collect()
    }

    pub(crate) fn control_rules_in(&self, ranges: &[(u64, u64)]) -> Vec<u64> {
        if ranges.is_empty() {
            return Vec::new();
        }
        self.rules
            .iter()
            .filter(|rule| {
                !rule.removed && rule.disruptive != Disruptive::Deny && rule.is_control()
            })
            .map(|rule| rule.id)
            .filter(|id| {
                ranges
                    .iter()
                    .any(|&(first, last)| (first..=last).contains(id))
            })
            .collect()
    }

    /// `TX` variables that a rule changes on every request, by setting,
    /// adding to or removing them, as lower-case name and rule id; rules in
    /// `excluded` do not run and are left out. A per-request setting of the
    /// same name does not survive such a rule. Only rules without any
    /// condition are found: one whose condition always holds, or one that a
    /// skip can jump over, is not.
    #[must_use]
    pub fn unconditional_variables(&self, excluded: &[(u64, u64)]) -> Vec<(String, u64)> {
        let mut found = Vec::new();
        let runs = |id: u64| {
            !excluded
                .iter()
                .any(|&(first, last)| (first..=last).contains(&id))
        };
        for rule in self
            .rules
            .iter()
            .filter(|rule| !rule.removed && runs(rule.id))
        {
            let [only] = rule.links.as_slice() else {
                continue;
            };
            if only.operator.is_some() {
                continue;
            }
            for setvar in &only.setvars {
                if let [Piece::Literal(name)] = setvar.name.pieces() {
                    found.push((String::from_utf8_lossy(name).to_ascii_lowercase(), rule.id));
                }
            }
        }
        found
    }

    /// Ids of the rules that will run, in file order.
    pub fn executable_rules(&self) -> Vec<u64> {
        self.rules
            .iter()
            .filter(|rule| !rule.removed)
            .map(|rule| rule.id)
            .collect()
    }
}

/// Whether a variable is the request body or comes from it. Every variable
/// is named, so that a new one must be decided on here.
fn var_reads_body(var: Variable) -> bool {
    match var {
        Variable::Args
        | Variable::ArgsCombinedSize
        | Variable::ArgsNames
        | Variable::ArgsPost
        | Variable::ArgsPostNames
        | Variable::Files
        | Variable::FilesCombinedSize
        | Variable::FilesNames
        | Variable::MultipartPartHeaders
        | Variable::RequestBody
        | Variable::RequestBodyLength
        | Variable::Xml => true,
        // What the rule itself matched so far: a value of one of its own
        // targets, which are looked at on their own.
        Variable::MatchedVar
        | Variable::MatchedVarName
        | Variable::MatchedVars
        | Variable::MatchedVarsNames
        // The parser's name, kept apart from the body.
        | Variable::ReqbodyProcessor
        | Variable::ArgsGet
        | Variable::ArgsGetNames
        | Variable::QueryString
        | Variable::RemoteAddr
        | Variable::RequestBasename
        | Variable::RequestCookies
        | Variable::RequestCookiesNames
        | Variable::RequestFilename
        | Variable::RequestHeaders
        | Variable::RequestHeadersNames
        | Variable::RequestLine
        | Variable::RequestMethod
        | Variable::RequestProtocol
        | Variable::RequestUri
        | Variable::RequestUriRaw
        | Variable::ResponseBody
        | Variable::ResponseContentLength
        | Variable::ResponseContentType
        | Variable::ResponseHeaders
        | Variable::ResponseHeadersNames
        | Variable::ResponseProtocol
        | Variable::ResponseStatus
        // Values set by rules, copied when they were set.
        | Variable::Tx => false,
    }
}

fn template_reads_body(template: &crate::template::Template) -> bool {
    template.pieces().iter().any(|piece| match piece {
        crate::template::Piece::Variable { var, .. } => var_reads_body(*var),
        crate::template::Piece::Literal(_) | crate::template::Piece::RuleId => false,
    })
}

fn link_reads_body(link: &Link) -> bool {
    link.targets.iter().any(|target| var_reads_body(target.var))
        || link
            .operator
            .as_ref()
            .and_then(|operator| operator.op.template())
            .is_some_and(template_reads_body)
        || link.setvars.iter().any(|setvar| {
            template_reads_body(&setvar.name)
                || match &setvar.value {
                    SetValue::Set(value) | SetValue::Add(value) | SetValue::Subtract(value) => {
                        template_reads_body(value)
                    }
                    SetValue::Unset => false,
                }
        })
        || link.ctls.iter().any(|ctl| match ctl {
            // Asks for the body to be read: of the body.
            Ctl::FormBody => true,
            Ctl::RuleEngine(_) | Ctl::RemoveRules(_) | Ctl::RemoveTarget(..) | Ctl::Nothing => {
                false
            }
        })
}

/// Whether any rule of phases 3 to 5, chained rules included, may read the
/// request body or what was parsed from it.
fn reads_body_late(rules: &[CompiledRule]) -> bool {
    rules.iter().filter(|rule| rule.phase >= 3).any(|rule| {
        rule.links.iter().any(link_reads_body)
            || rule.msg.as_ref().is_some_and(template_reads_body)
            || rule.logdata.as_ref().is_some_and(template_reads_body)
    })
}
