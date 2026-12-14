//! Parser for the ModSecurity rule language (SecLang).
//!
//! Parsing never stops at the first problem and never drops anything silently:
//! every construct the parser cannot understand, every name it does not know,
//! and every spelling that implementations of the language read differently
//! becomes a [`Diagnostic`]. A rule set that loads with diagnostics must not be
//! put into service, because a rule that was skipped or misread is an attack
//! that will not be detected.
//!
//! What this layer does not check, because it needs the whole rule set rather
//! than one file: that `skipAfter` targets exist, that ids are unique across
//! files, and that rules named by update and removal directives exist.

mod ast;
mod lexer;
mod names;
mod parser;

pub use ast::{
    Action, Diagnostic, DiagnosticKind, Directive, OperatorSpec, ParsedFile, Rule, RuleSelector,
    Selector, VariableSpec,
};
pub use parser::parse;
