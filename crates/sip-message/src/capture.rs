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
    /// [`line_cost`](Self::line_cost); the first line of every name asked for
    /// is charged whether the message carries it or not.
    pub entry_bytes: usize,
}

impl CaptureLimits {
    /// What a line costs beyond its name and its value, so that lines with no
    /// value count against the bound: above what the call record's encoding
    /// frames one with.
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
///
/// The capture holds `limits`. A value past its bound, or past what is left of
/// the entry's, keeps its start, cut on a character boundary, and is marked.
/// The first line of every name is charged ahead, so a name the message
/// carries always shows, its value empty when nothing is left for it; a later
/// line the entry has no room for is left out with those after it, and the
/// last line kept of that name is marked.
pub fn captured_headers(
    headers: &[SipHeader],
    names: &[HeaderName],
    _served_first: &[HeaderName],
    limits: CaptureLimits,
) -> Vec<CapturedHeader> {
    let mut out: Vec<CapturedHeader> = Vec::new();
    let first_lines = names.iter().map(CaptureLimits::line_cost).fold(0, usize::saturating_add);
    let mut room = limits.entry_bytes.saturating_sub(first_lines);
    for name in names {
        let lines = headers.iter().filter(|h| name.matches(&h.name));
        for (nth, line) in lines.enumerate() {
            if nth > 0 {
                let Some(left) = room.checked_sub(CaptureLimits::line_cost(name)) else {
                    if let Some(last) = out.last_mut() {
                        last.truncated = true;
                    }
                    break;
                };
                room = left;
            }
            let written = line.value.as_str();
            let value = start_of(written, limits.value_bytes.min(room));
            room = room.saturating_sub(value.len());
            out.push(CapturedHeader {
                name: name.as_wire_str().to_string(),
                value: value.to_string(),
                truncated: value.len() < written.len(),
            });
        }
    }
    out
}

/// The longest start of `value` of at most `max` bytes that ends on a
/// character boundary.
fn start_of(value: &str, max: usize) -> &str {
    value.get(..value.floor_char_boundary(max)).unwrap_or(value)
}

#[cfg(test)]
mod tests;
