//! XSS detection by tokenizing the input as HTML5, in every context it
//! might be placed in, and looking for dangerous tags, attributes and URLs.
//!
//! Ported from libinjection v4.0.0 (commit
//! 211782219663f889f471650150df12b623c5766e), files
//! `src/libinjection_html5.c` and `src/libinjection_xss.c`. BSD-3-Clause.
//!
//! Copyright (c) 2012-2016, Nick Galbreath
//! Copyright (c) 2017-2024, libinjection Contributors
//! All rights reserved.
//!
//! The port is meant to agree with the original on every input, quirks
//! included, because rule sets are written and tuned against the original.
//! Do not fix a detection gap here without deciding to diverge on purpose.

// Part of the tokenizer's surface exists for the conformance tests, which
// compare token streams with the original's.
#![allow(dead_code)]

pub(crate) mod html5;
mod tables;
pub(crate) mod verdict;

use html5::Context;
use verdict::{is_xss, Verdict};

/// `libinjection_xss`: whether the input is an XSS attempt in any of the
/// contexts it might be placed in.
///
/// The original returns its error code, which is non-zero, where this
/// returns `true`: a tokenizer failure is reported as a detection rather
/// than let through.
pub(crate) fn detect(input: &[u8]) -> bool {
    Context::ALL
        .iter()
        .any(|&context| is_xss(input, context) != Verdict::Clean)
}
