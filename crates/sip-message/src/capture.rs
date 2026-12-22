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
    /// is charged whether the message carries it or not. What is left past
    /// those charges and one [`value_bytes`](Self::value_bytes) for the names
    /// served first, divided by the count of the other names, is what each of
    /// these keeps whatever the others carry.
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
/// The capture holds `limits`. What does not fit is cut and marked: a value
/// keeps its start, the elements a `;` or a `,` ends whole (a value of one
/// element its first bytes), and a name's lines past its part are left out,
/// its last line kept being marked. Every name's first line is charged ahead,
/// so a name the message carries always shows. The names in `served_first`
/// then take what their lines ask for, up to one value's bound or what the
/// others leave, whichever is more, and each shares its part equally between
/// its lines, so that a long line leaves a short one whole; the others share
/// the rest equally, what one does not ask for going to those that do, and
/// each spends its part line by line. So no name's lines take another's part.
pub fn captured_headers(
    headers: &[SipHeader],
    names: &[HeaderName],
    served_first: &[HeaderName],
    limits: CaptureLimits,
) -> Vec<CapturedHeader> {
    let is_first = |name: &HeaderName| served_first.iter().any(|f| f.matches(name.as_wire_str()));
    let asks: Vec<(bool, usize)> = names
        .iter()
        .map(|name| (is_first(name), asked(headers, name, limits.value_bytes)))
        .collect();
    let of = |first: bool| asks.iter().filter(move |(f, _)| *f == first).map(|(_, ask)| *ask);
    let first_lines = names.iter().map(CaptureLimits::line_cost).fold(0, usize::saturating_add);
    let room = limits.entry_bytes.saturating_sub(first_lines);
    let left_by_others = room.saturating_sub(of(false).fold(0, usize::saturating_add));
    let room_first = left_by_others.max(limits.value_bytes).min(room);
    let taken_first = of(true).fold(0, usize::saturating_add).min(room_first);
    let part_first = equal_part(of(true).collect(), room_first);
    let part = equal_part(of(false).collect(), room.saturating_sub(taken_first));
    let mut out = Vec::new();
    for (name, (first, asked)) in names.iter().zip(&asks) {
        let part = if *first { part_first } else { part };
        let value_bytes = if *first && *asked > part {
            line_part(headers, name, part, limits.value_bytes)
        } else {
            limits.value_bytes
        };
        keep_lines(&mut out, headers, name, part, value_bytes);
    }
    out
}

/// The most bytes each value of `name` keeps, when its lines ask for more than
/// `part`: an equal part of what the charges of the lines leave, what a
/// shorter value does not ask for going to the longer ones. The later lines
/// counted are those whose charges fit in half of `part`, so a flood of lines
/// leaves each one kept a readable start.
fn line_part(headers: &[SipHeader], name: &HeaderName, part: usize, value_bytes: usize) -> usize {
    let mut asks = values_of(headers, name).map(|value| value.len().min(value_bytes));
    let mut counted: Vec<usize> = asks.next().into_iter().collect();
    let (mut charged, charge) = (0_usize, CaptureLimits::line_cost(name));
    for ask in asks {
        let with_line = charged.saturating_add(charge);
        if with_line > part.saturating_div(2) {
            break;
        }
        charged = with_line;
        counted.push(ask);
    }
    equal_part(counted, part.saturating_sub(charged)).min(value_bytes)
}

/// The header lines of `name`, their values as written.
fn values_of<'a>(headers: &'a [SipHeader], name: &'a HeaderName) -> impl Iterator<Item = &'a str> {
    headers.iter().filter(|h| name.matches(&h.name)).map(|h| h.value.as_str())
}

/// What the lines of `name` ask for beside the first line's charge, each value
/// counted up to `value_bytes`.
fn asked(headers: &[SipHeader], name: &HeaderName, value_bytes: usize) -> usize {
    let later_lines = values_of(headers, name).skip(1).map(|_| CaptureLimits::line_cost(name));
    values_of(headers, name)
        .map(|value| value.len().min(value_bytes))
        .chain(later_lines)
        .fold(0, usize::saturating_add)
}

/// The most each of `asks` may take of `room` when those that ask for less than
/// an equal part leave the difference to the others: `usize::MAX` when all fit.
fn equal_part(mut asks: Vec<usize>, room: usize) -> usize {
    asks.sort_unstable();
    let mut left = room;
    for (ask, sharing) in asks.iter().zip((1..=asks.len()).rev()) {
        let part = left.checked_div(sharing).unwrap_or(left);
        if *ask > part {
            return part;
        }
        left = left.saturating_sub(*ask);
    }
    usize::MAX
}

/// Append to `out` the lines of `name` that fit in `part` bytes, its first
/// line's charge apart; the last one is marked when a later one does not fit.
fn keep_lines(
    out: &mut Vec<CapturedHeader>,
    headers: &[SipHeader],
    name: &HeaderName,
    part: usize,
    value_bytes: usize,
) {
    let mut left = part;
    for (nth, written) in values_of(headers, name).enumerate() {
        if nth > 0 {
            let Some(after_charge) = left.checked_sub(CaptureLimits::line_cost(name)) else {
                if let Some(last) = out.last_mut() {
                    last.truncated = true;
                }
                return;
            };
            left = after_charge;
        }
        let value = start_of(written, value_bytes.min(left));
        left = left.saturating_sub(value.len());
        out.push(CapturedHeader {
            name: name.as_wire_str().to_string(),
            value: value.to_string(),
            truncated: value.len() < written.len(),
        });
    }
}

/// The start of `value` within `max` bytes that reads as no other value: the
/// elements a `;` or a `,` ends there, whole, or nothing when the first is
/// longer. A separator in a quoted string or between angle brackets is data
/// (RFC 3261 §25.1). A value with no separator is one element: its longest
/// start on a character boundary, which its mark alone tells from a whole one.
fn start_of(value: &str, max: usize) -> &str {
    if value.len() <= max {
        return value;
    }
    let mut ends = separators(value).peekable();
    if ends.peek().is_none() {
        return value.get(..value.floor_char_boundary(max)).unwrap_or(value);
    }
    let end = ends.take_while(|at| *at <= max).last().unwrap_or(0);
    value.get(..end).unwrap_or("")
}

/// The places of the `;` and `,` of `value` outside its quoted strings and
/// angle brackets. A quote or a `<` that never closes is a character like any
/// other. The walk is linear in `value`: once one is found unclosed, none
/// after it closes, so the search for an end is not run again.
fn separators(value: &str) -> impl Iterator<Item = usize> + '_ {
    let (mut quotes_close, mut brackets_close) = (true, true);
    let mut resume_at = 0;
    value.bytes().enumerate().filter_map(move |(at, byte)| {
        if at < resume_at {
            return None;
        }
        let inside = at.saturating_add(1);
        let end = match byte {
            b';' | b',' => return Some(at),
            b'"' if quotes_close => {
                let end = quoted_string_end(value, inside);
                quotes_close = end.is_some();
                end
            }
            b'<' if brackets_close => {
                let end = value.bytes().enumerate().skip(inside).find(|(_, b)| *b == b'>');
                brackets_close = end.is_some();
                end.map(|(at, _)| at)
            }
            _ => None,
        };
        if let Some(end) = end {
            resume_at = end.saturating_add(1);
        }
        None
    })
}

/// The place of the quote that closes the quoted string whose text starts at
/// `from` (RFC 3261 §25.1: a backslash escapes the character after it).
fn quoted_string_end(value: &str, from: usize) -> Option<usize> {
    let mut escaped = false;
    let mut text = value.bytes().enumerate().skip(from);
    let closing = text.find(|(_, byte)| {
        let closes = *byte == b'"' && !escaped;
        escaped = *byte == b'\\' && !escaped;
        closes
    });
    closing.map(|(at, _)| at)
}

#[cfg(test)]
mod tests;
