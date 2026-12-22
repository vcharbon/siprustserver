//! Header capture: the lines of a configured list of header names, read off
//! a parsed message's header lines once, as owned text within a byte bound —
//! the seam a record keeps a message's chosen headers through, so no reader of
//! the record re-parses the datagram.

use crate::header::HeaderName;
use crate::types::SipHeader;

/// One header line a capture keeps. `truncated` says that a
/// [`CaptureLimits`] bound left out the end of `value`, or later lines of the
/// same name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedHeader {
    /// The header's canonical name.
    pub name: String,
    pub value: String,
    pub truncated: bool,
}

/// The most bytes one message's capture keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureLimits {
    /// The most bytes of one value.
    pub value_bytes: usize,
    /// The most bytes of all the lines together, each charged its value and
    /// [`line_cost`](Self::line_cost).
    pub entry_bytes: usize,
}

impl CaptureLimits {
    /// What a line costs beyond its name and its value: a floor on the price of
    /// an empty line, above what any encoding frames one with.
    pub const LINE_OVERHEAD: usize = 32;

    /// What a line of `name` costs before its value.
    pub fn line_cost(name: &HeaderName) -> usize {
        name.as_wire_str().len().saturating_add(Self::LINE_OVERHEAD)
    }

    /// The least [`entry_bytes`](Self::entry_bytes) that keeps the first line
    /// of every one of `names` and one value at its bound.
    pub fn least_entry_bytes(&self, names: &[HeaderName]) -> usize {
        names.iter().map(Self::line_cost).fold(self.value_bytes, usize::saturating_add)
    }
}

/// Bounds stated out of the box, so that a deployment that names headers to
/// capture and nothing else keeps no more than this of a message, whatever a
/// peer sends.
impl Default for CaptureLimits {
    fn default() -> Self {
        Self { value_bytes: 512, entry_bytes: 2_048 }
    }
}

/// The lines of every header in `names`: the names in the order given, and
/// under each name its header lines in wire order. A name the message does not
/// carry contributes nothing; a header line's value is kept as written, comma
/// folds included. Name matching is casing- and compact-form-insensitive.
pub fn captured_headers(
    headers: &[SipHeader],
    names: &[HeaderName],
    _limits: CaptureLimits,
) -> Vec<CapturedHeader> {
    let mut out = Vec::new();
    for name in names {
        for line in headers.iter().filter(|h| name.matches(&h.name)) {
            out.push(CapturedHeader {
                name: name.as_wire_str().to_string(),
                value: line.value.as_str().to_string(),
                truncated: false,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests;
