//! The reusable vocabulary of the four-wrapper pattern (ADR-0004).
//!
//! The wrappers themselves are per-service **decorator structs** (they live in
//! each layer crate's `contracts` module, because the wrapped trait differs).
//! What every layer shares, and what this module holds, is the **failure
//! shapes** they raise ([`PropertyViolation`], [`ParanoidViolation`]). They
//! compose outermost to innermost as
//! `property(paranoid_inputs(scoped_audit(impl)))`: preconditions are checked
//! before contract properties, and recording sits closest to the impl.
//!
//! Severity routing for findings is on [`crate::RunContext`]; the cross-call
//! finding ledger is [`crate::RecordedAnomaly`]. Parity (blue-vs-green) has no
//! rule trait here — it is a direct deep-equal of two impls' outputs, written
//! inline where two deterministic impls exist.

use std::fmt;

/// A failed CONTRACT property. For a service whose methods return `Result`, a
/// decorator surfaces this in the error channel; for an infallible method it
/// is a defect. Carries the property id for caller-side dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyViolation {
    pub property_id: &'static str,
    pub detail: String,
}

impl fmt::Display for PropertyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.property_id, self.detail)
    }
}

impl std::error::Error for PropertyViolation {}

/// A violated caller-side precondition — a programmer error. Decorators raise
/// it by panicking; tests
/// exercising the precondition surface catch it with `#[should_panic]` /
/// `catch_unwind`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParanoidViolation {
    pub check: &'static str,
    pub detail: String,
}

impl ParanoidViolation {
    pub fn new(check: &'static str, detail: impl Into<String>) -> Self {
        Self { check, detail: detail.into() }
    }
}

impl fmt::Display for ParanoidViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "paranoid precondition {}: {}", self.check, self.detail)
    }
}

impl std::error::Error for ParanoidViolation {}
