//! [`RuleDiagnostic`]: an input a rule could not read, or one that read and
//! named nothing the node has.

/// An input a rule could not act on, stated as a fact instead of absorbed into
/// a fabricated value. A rule that hits one names the field and why, emits
/// whatever refusal it owns (a reject response, a terminated subscription), and
/// lets the engine log and count the diagnostic — the alternative a rule surface
/// without this seam is forced into is choosing between silence and acting as if
/// the input were fine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleDiagnostic {
    /// The input that did not serve (`refer_to`, `destination.port`, …).
    pub field: String,
    /// Why it did not.
    pub reason: String,
    /// Whether it did not read, or read and named nothing the node has.
    pub kind: DiagnosticKind,
}

/// What was wrong with the input a [`RuleDiagnostic`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticKind {
    /// The input did not read: no value of its type.
    Unreadable,
    /// The input read and names nothing the node has (a home it does not
    /// serve).
    Unknown,
}

impl RuleDiagnostic {
    pub fn unreadable(field: impl Into<String>, reason: impl Into<String>) -> Self {
        Self { field: field.into(), reason: reason.into(), kind: DiagnosticKind::Unreadable }
    }

    /// An input that read and names nothing the node has.
    pub fn unknown(field: impl Into<String>, reason: impl Into<String>) -> Self {
        Self { field: field.into(), reason: reason.into(), kind: DiagnosticKind::Unknown }
    }
}

impl std::fmt::Display for RuleDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self.kind {
            DiagnosticKind::Unreadable => "unreadable",
            DiagnosticKind::Unknown => "unknown",
        };
        write!(f, "{kind} {}: {}", self.field, self.reason)
    }
}
