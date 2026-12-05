//! What the parties of a call wrote to the node (ADR-0077 §2): the header
//! lines each party originated in what it sent a home, and the Request-URIs
//! and Refer-To URIs it stated, each kept with the call it belongs to and the
//! place in the trace it was sent at. No Via line is a party's, nor what a
//! response echoes of the request it answers (From, To, Call-ID, CSeq: RFC
//! 3261 §8.2.6.2). A line the node later sends in that call repeating one of
//! them is the party's, relayed as written; nothing else is.

use std::collections::HashMap;
use std::net::SocketAddr;

use sip_message::param_codec::decode_param;

/// The parameters whose values carry this stack's call mark, `ordinal|a-leg
/// Call-ID|a-leg From-tag`: the Via's `cr` and the Contact URI's `callRef`.
pub(super) const MARK_PARAMS: [&str; 2] = [";cr=", ";callRef="];

/// The call each Call-ID of a trace belongs to, named by its caller's
/// Call-ID: the caller's own, a dialled leg's `<n>-<caller's>` (ADR-0059),
/// and any Call-ID a datagram bearing a call mark of that caller states. A
/// Call-ID tied to no caller is a call of its own.
pub(super) struct Calls {
    of: HashMap<String, String>,
}

impl Calls {
    /// The calls of `trace`, whose callers' Call-IDs are `callers`.
    pub(super) fn of(trace: &[(SocketAddr, SocketAddr, Vec<u8>)], callers: &[&str]) -> Self {
        let mut of: HashMap<String, String> =
            callers.iter().map(|id| (id.to_string(), id.to_string())).collect();
        for (_, _, raw) in trace {
            let text = String::from_utf8_lossy(raw);
            let Some(call_id) = header_values(&text, "call-id").next() else { continue };
            if of.contains_key(call_id) {
                continue;
            }
            let dialled = callers.iter().find(|caller| is_dialled_call_id(call_id, caller));
            let marked = || marked_callers(&text).find(|id| callers.contains(&id.as_str()));
            if let Some(caller) = dialled.map(|c| c.to_string()).or_else(marked) {
                of.insert(call_id.to_string(), caller);
            }
        }
        Self { of }
    }

    /// The call of the datagram `text`: its Call-ID's, else its Call-ID
    /// itself; none for a datagram stating no Call-ID.
    pub(super) fn of_datagram(&self, text: &str) -> Option<String> {
        let call_id = header_values(text, "call-id").next()?;
        Some(self.of.get(call_id).cloned().unwrap_or_else(|| call_id.to_string()))
    }
}

/// A header line a party sent the node: its name in long form, lower case,
/// and its value up to its parameters.
struct Line {
    at: usize,
    call: String,
    name: String,
    base: String,
}

/// A Request-URI or a Refer-To URI a party sent the node, as written.
struct Uri {
    at: usize,
    call: String,
    uri: String,
}

/// What the parties of a trace sent the node.
pub(super) struct Written {
    lines: Vec<Line>,
    uris: Vec<Uri>,
}

impl Written {
    /// What each datagram of `trace` sent to a home (`is_home`) by a party
    /// stated, by the call `calls` puts it in.
    pub(super) fn of(
        trace: &[(SocketAddr, SocketAddr, Vec<u8>)],
        is_home: impl Fn(SocketAddr) -> bool,
        calls: &Calls,
    ) -> Self {
        let (mut lines, mut uris) = (Vec::new(), Vec::new());
        for (at, (from, to, raw)) in trace.iter().enumerate() {
            if is_home(*from) || !is_home(*to) {
                continue;
            }
            let text = String::from_utf8_lossy(raw);
            let Some(call) = calls.of_datagram(&text) else { continue };
            let uri = request_uri(&text);
            if let Some(uri) = uri {
                uris.push(Uri { at, call: call.clone(), uri: uri.to_string() });
            }
            for (name, value) in header_lines(&text) {
                let (name, base) = (long_name(name), value_base(value).to_string());
                if !is_originated(&name, uri.is_some()) {
                    continue;
                }
                if name == "refer-to" {
                    let uri = base.trim_start_matches('<').trim_end_matches('>').to_string();
                    uris.push(Uri { at, call: call.clone(), uri });
                }
                lines.push(Line { at, call: call.clone(), name, base });
            }
        }
        Self { lines, uris }
    }

    /// `text`, a datagram of the call `call` a home sends at place `at`,
    /// without what a party of that call sent the node before it: its
    /// Request-URI where it equals a party's Request-URI or Refer-To URI
    /// exactly, and on each header line the value up to its parameters where
    /// a party sent a line of that name with that value up to its parameters.
    /// The rest of each line, and the body, kept.
    pub(super) fn without_party_text(&self, at: usize, call: Option<&str>, text: &str) -> String {
        let Some(call) = call else { return text.to_string() };
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text, ""));
        let mut lines = head.split("\r\n");
        let mut kept = Vec::new();
        if let Some(first) = lines.next() {
            let uri = request_uri(first).filter(|uri| self.stated_uri(at, call, uri));
            kept.push(uri.map_or_else(|| first.to_string(), |uri| first.replacen(uri, "", 1)));
        }
        for line in lines {
            kept.push(self.without_party_value(at, call, line));
        }
        format!("{}\r\n\r\n{body}", kept.join("\r\n"))
    }

    /// Whether a party of `call` stated `uri` before place `at`.
    fn stated_uri(&self, at: usize, call: &str, uri: &str) -> bool {
        self.uris.iter().any(|u| u.at < at && u.call == call && u.uri == uri)
    }

    /// The header line `line` without its value up to its parameters where a
    /// party of `call` sent a line of that name with that value before
    /// place `at`; else `line`.
    fn without_party_value(&self, at: usize, call: &str, line: &str) -> String {
        let Some((name, value)) = line.split_once(':') else { return line.to_string() };
        let (long, base) = (long_name(name), value_base(value));
        let written =
            |l: &Line| l.at < at && l.call == call && l.name == long && l.base.as_str() == base;
        if base.is_empty() || !self.lines.iter().any(written) {
            return line.to_string();
        }
        let rest = value.trim_start().strip_prefix(base).unwrap_or(value);
        format!("{name}:{rest}")
    }
}

/// The header lines a response echoes of the request it answers (RFC 3261
/// §8.2.6.2), each in its long form.
const ECHOED: [&str; 4] = ["from", "to", "call-id", "cseq"];

/// Whether a line named `name`, in its long form, of a request
/// (`in_request`) or a response a party sent is the party's own: no Via
/// line is, nor a line a response echoes of the request it answers.
fn is_originated(name: &str, in_request: bool) -> bool {
    name != "via" && (in_request || !ECHOED.contains(&name))
}

/// The Request-URI of the request whose start line opens `text`.
fn request_uri(text: &str) -> Option<&str> {
    let first = text.split("\r\n").next()?;
    let mut parts = first.splitn(3, ' ');
    let (_, uri, version) = (parts.next()?, parts.next()?, parts.next()?);
    version.starts_with("SIP/").then_some(uri)
}

/// Each header line of `text` as `(name, value)`, in order; the body is not
/// read.
fn header_lines(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.split("\r\n").skip(1).take_while(|line| !line.is_empty()).filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        Some((name.trim(), value))
    })
}

/// The value of each header line of `text` named `name` in its long form,
/// trimmed, in order.
pub(super) fn header_values<'a>(text: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> {
    header_lines(text).filter(move |(n, _)| long_name(n) == name).map(|(_, v)| v.trim())
}

/// The long form of the header name `name`, lower case (RFC 3261 §7.3.3).
fn long_name(name: &str) -> String {
    let name = name.trim().to_ascii_lowercase();
    let long = match name.as_str() {
        "i" => "call-id",
        "m" => "contact",
        "e" => "content-encoding",
        "l" => "content-length",
        "c" => "content-type",
        "f" => "from",
        "s" => "subject",
        "k" => "supported",
        "t" => "to",
        "v" => "via",
        "r" => "refer-to",
        "b" => "referred-by",
        "o" => "event",
        "u" => "allow-events",
        "x" => "session-expires",
        _ => return name,
    };
    long.to_string()
}

/// A header value up to its parameters: through its closing `>` when it
/// encloses its URI in angle brackets, else up to its first `;`, trimmed.
fn value_base(value: &str) -> &str {
    let value = value.trim();
    match (value.find('<'), value.find('>')) {
        (Some(open), Some(close)) if open < close => &value[..=close],
        _ => value.split(';').next().unwrap_or(value).trim_end(),
    }
}

/// Whether `call_id` is the Call-ID a dialled leg takes from its caller's
/// `caller`: `<n>-<caller>`, `n` the leg's number (ADR-0059).
pub(super) fn is_dialled_call_id(call_id: &str, caller: &str) -> bool {
    call_id
        .strip_suffix(caller)
        .and_then(|head| head.strip_suffix('-'))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The caller's Call-ID each call mark of `text` states.
fn marked_callers(text: &str) -> impl Iterator<Item = String> + '_ {
    MARK_PARAMS.into_iter().flat_map(move |param| {
        text.match_indices(param).filter_map(move |(start, _)| {
            let value = &text[start + param.len()..];
            let end = value.find([';', '>', ',', ' ', '\r', '\n', '?']).unwrap_or(value.len());
            decode_param(&value[..end]).split('|').nth(1).map(str::to_string)
        })
    })
}
