//! Rule engine for mxwaf, compatible with the ModSecurity rule language.
//!
//! The engine has no dependency on any proxy: the same library backs the
//! in-process proxy module, the external-processing service and offline tests.
//!
//! [`RuleSet::compile`] loads rule files. [`Waf::inspect`] runs every detection
//! layer against a [`Request`] and returns one [`Decision`];
//! [`RuleSet::evaluate`] is the rule layer on its own.

pub mod behavior;
mod category;
pub mod context;
mod json;
mod multipart;
mod operator;
mod request;
mod ruleset;
pub mod seclang;
mod semantic;
mod sqli;
mod template;
pub mod threat;
mod transaction;
mod transform;
mod unicode_map;
mod variables;
mod waf;
mod xml;
mod xss;

pub use category::{Category, Source};
pub use request::{Request, Response};
pub use ruleset::{
    DataFile, EngineMode, IgnoredDirective, LoadError, LoadReport, RuleInfo, RuleSet, SourceFile,
    UnsupportedRule,
};
pub use semantic::{agreeing_with, released_by, Confidence, Kind};
pub use transaction::{Allowed, Interruption, Outcome, RuleMatch, DEFAULT_MAX_ARGUMENTS};
pub use waf::{
    Action, Attack, Cause, ContextPolicy, ContextSkip, Deadline, Decision, Inspection, Layer, Mode,
    Policy, RawScan, ReadFailure, ResponseInspection, Semantic, SemanticExclusion, Signal,
    TargetExclusion, TruncatedBody, UnparsedBody, Waf, EXCLUDABLE_COLLECTIONS, MAX_REQUEST_POINTS,
    MAX_TARGET_BYTES, MAX_TARGET_EXCLUSIONS, SEMANTIC_COLLECTIONS,
};
