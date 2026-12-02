//! The rewrite pass judged by the stack's own parser, both ways. For a drawn
//! message (a final, relayed or the stack's own, an in-dialog request, a new
//! request; toward an IP literal or a name; lines under, at and over the
//! node's bounds under long, compact and odd-cased names; heads at and past
//! the head-line bound; sizes about the largest UDP payload) and a drawn edit
//! set (sets, removals of present and absent headers, restatements of a
//! header's current lines; values edged with every Unicode white-space
//! character, CR, LF and NUL, sized at the bounds):
//!
//! - a message whose edits are discarded leaves byte for byte as built, and
//!   its edit set was not one of removals and restatements alone, each
//!   removal of a header absent or freely restated;
//! - a message that leaves changed reads under the node's limits, or the
//!   message as built already failed them and the copy reads under limits
//!   widened to the message's own measure; each of its lines past the line
//!   bound is a line of the message as built, of the same header with the
//!   same value, paired one to one; toward an IP literal it holds no more
//!   bytes than the largest UDP payload, or than the message as built as the
//!   stack writes it again unedited, its names in their long forms;
//! - [`commits`], asked by the point of the set it answers, says the set
//!   is committed exactly where the landing pass commits it.

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;

use proptest::prelude::*;
use proptest::strategy::ValueTree;
use sip_message::datagram::max_udp_payload;
use sip_message::header::{HeaderName, Restatement};
use sip_message::parser::custom::scanner::header_block;
use sip_message::parser::custom::CustomParser;
use sip_message::{
    header_line_length, FirstIngressBound, SipHeader, SipMessage, SipParser, SipParserLimits,
};

use super::tests::{call_of, effect, noted, rewritten};
use super::*;
use crate::test_call::caller_of;

thread_local! {
    static DRAWN: RefCell<Vec<Edit>> = const { RefCell::new(Vec::new()) };
    static JUDGED: Cell<Option<bool>> = const { Cell::new(None) };
}

/// The drawn edit set, on every message, with what [`commits`] says of it
/// kept.
fn drawn(out: &Outbound<'_>) -> Rewrite {
    let edits = DRAWN.with(|d| d.borrow().clone());
    JUDGED.with(|judged| judged.set(Some(commits(out, &edits))));
    Rewrite { edits, notes: Vec::new() }
}

/// Every character Unicode names white space, and the control bytes a value
/// must never carry.
const EDGES: &[char] = &[
    '\u{0}', '\u{9}', '\u{a}', '\u{b}', '\u{c}', '\u{d}', '\u{20}', '\u{85}', '\u{a0}', '\u{1680}',
    '\u{2000}', '\u{2001}', '\u{2002}', '\u{2003}', '\u{2004}', '\u{2005}', '\u{2006}', '\u{2007}',
    '\u{2008}', '\u{2009}', '\u{200a}', '\u{2028}', '\u{2029}', '\u{202f}', '\u{205f}', '\u{3000}',
];

/// The names edits are drawn from: extension names in two casings, a known
/// header by its long, its odd-cased and its compact name, a header no built
/// message takes, and `Reason`.
const NAMES: &[&str] =
    &["X-A", "x-a", "X-Secret", "Subject", "SUBJECT", "s", "Reason", "Via", "X-New"];

/// The names a message as built carries beside its own.
const LINE_NAMES: &[&str] = &["X-A", "x-a", "X-Secret", "Subject", "SUBJECT", "s", "X-Long"];

/// The address an IP-literal destination names.
const LITERAL: ([u8; 4], u16) = ([192, 0, 2, 1], 5060);

/// The longest value of a line the bulk of a message is drawn in.
const BULK_VALUE: usize = 7_900;

/// What a drawn message is.
#[derive(Debug, Clone, Copy)]
enum Kind {
    Final(u16),
    InDialog,
    NewRequest,
}

/// The length the test draws a value to: `bound` less a line's name and
/// separator, moved by `delta`, or a short value.
fn sized(name: &str, bound: usize, delta: i64, short: bool) -> usize {
    if short {
        return 3;
    }
    let long = if name.len() == 1 { "Subject".len() } else { name.len() };
    let at = bound.saturating_sub(long + 2) as i64 + delta;
    at.clamp(1, 8_000) as usize
}

fn value(len: usize, edge: Edge) -> String {
    let core = "v".repeat(len);
    match edge {
        None => core,
        Some((c, n, true)) => format!("{}{core}", c.to_string().repeat(n)),
        Some((c, n, false)) => format!("{core}{}", c.to_string().repeat(n)),
    }
}

fn kind() -> impl Strategy<Value = Kind> {
    prop_oneof![
        Just(Kind::Final(486)),
        Just(Kind::Final(503)),
        Just(Kind::InDialog),
        Just(Kind::NewRequest),
    ]
}

fn edge() -> impl Strategy<Value = Edge> {
    prop_oneof![
        2 => Just(None),
        3 => (prop::sample::select(EDGES), 1usize..=40, any::<bool>()).prop_map(Some),
    ]
}

/// The limits a node reads under: its line bound, its head-line bound, and
/// the first-ingress bound.
fn limits() -> impl Strategy<Value = SipParserLimits> {
    (
        prop::sample::select(vec![100usize, 300, 8_192]),
        prop::sample::select(vec![24usize, SipParserLimits::DEFAULT.max_header_lines]),
        prop::sample::select(vec![200usize, 8_192]),
        prop::sample::select(vec![24usize, 100]),
    )
        .prop_map(|(line, lines, first_line, first_lines)| SipParserLimits {
            max_header_length: line,
            max_header_lines: lines,
            first_ingress: FirstIngressBound {
                header_length: first_line,
                header_lines: first_lines,
                ..FirstIngressBound::DEFAULT
            },
            ..SipParserLimits::DEFAULT
        })
}

/// What edges a value: a character, how many of it, and whether it leads.
type Edge = Option<(char, usize, bool)>;

/// A drawn value: the delta from the bound it is sized at, whether it is a
/// short value instead, and its edge.
type DrawnValue = (i64, bool, Edge);

/// A drawn line: a name and its value.
type Drawn = (&'static str, i64, bool, Edge);

/// A drawn edit.
#[derive(Debug, Clone)]
enum DrawnEdit {
    /// The header set to the values drawn.
    Set(&'static str, Vec<DrawnValue>),
    Remove(&'static str),
    /// The header set to the lines the message as built carries of it.
    Restate(&'static str),
    /// The header set to its current lines stated twice.
    Twice(&'static str),
    /// The header set to a value as long as the message's longest line of
    /// those it carries beside its own, one byte of it changed.
    AsLong(&'static str),
}

fn line() -> impl Strategy<Value = Drawn> {
    (prop::sample::select(LINE_NAMES), -2i64..=2, any::<bool>(), edge())
}

/// A message's own lines: up to four drawn, led two times in three by a line
/// past the line bound under a compact, an odd-cased or a lower-cased name.
fn lines() -> impl Strategy<Value = Vec<Drawn>> {
    let named = prop::sample::select(vec!["s", "SUBJECT", "x-a"]);
    let long = prop::option::weighted(2.0 / 3.0, named);
    (long, prop::collection::vec(line(), 0..=4)).prop_map(|(long, lines)| {
        long.map(|name| (name, 2, false, None)).into_iter().chain(lines).collect()
    })
}

/// A removal of any header or of one the message's own lines name, or a
/// restatement of one they name.
fn quiet_edit() -> impl Strategy<Value = DrawnEdit> {
    prop_oneof![
        1 => prop::sample::select(NAMES).prop_map(DrawnEdit::Remove),
        1 => prop::sample::select(LINE_NAMES).prop_map(DrawnEdit::Remove),
        1 => prop::sample::select(LINE_NAMES).prop_map(DrawnEdit::Restate),
        1 => Just(DrawnEdit::Remove("Reason")),
    ]
}

fn edit() -> impl Strategy<Value = DrawnEdit> {
    prop_oneof![
        3 => (
            prop::sample::select(NAMES),
            prop::collection::vec((-2i64..=2, any::<bool>(), edge()), 1..=3),
        )
            .prop_map(|(name, values)| DrawnEdit::Set(name, values)),
        3 => quiet_edit(),
        1 => prop::sample::select(LINE_NAMES).prop_map(DrawnEdit::Twice),
        1 => prop::sample::select(NAMES).prop_map(DrawnEdit::AsLong),
    ]
}

/// An edit set: any edits, or removals and restatements alone.
fn edits() -> impl Strategy<Value = Vec<DrawnEdit>> {
    prop_oneof![
        3 => prop::collection::vec(edit(), 0..=4),
        2 => prop::collection::vec(quiet_edit(), 1..=4),
    ]
}

/// One drawn case.
#[derive(Debug, Clone)]
struct Case {
    kind: Kind,
    /// The message is the stack's own, not relayed.
    authored: bool,
    /// It is sent toward an IP literal, not a name.
    literal: bool,
    limits: SipParserLimits,
    lines: Vec<Drawn>,
    /// How far from the largest UDP payload the bulk of the message brings
    /// its size; no bulk where `None`.
    bulk: Option<i64>,
    /// How far from the head-line bound the pads bring its head; no pads
    /// where `None`.
    over: Option<i64>,
    edits: Vec<DrawnEdit>,
}

fn case() -> impl Strategy<Value = Case> {
    (
        (kind(), any::<bool>(), any::<bool>()),
        limits(),
        lines(),
        prop_oneof![1 => Just(None), 1 => (-3_000i64..=3_000).prop_map(Some)],
        prop_oneof![1 => Just(None), 2 => (-2i64..=2).prop_map(Some)],
        edits(),
    )
        .prop_map(|((kind, authored, literal), limits, lines, bulk, over, edits)| Case {
            kind,
            authored,
            literal,
            limits,
            lines,
            bulk,
            over,
            edits,
        })
}

/// The message `kind` of `call`, carrying `lines`; `None` where the stack
/// does not build it.
fn built(kind: Kind, call: &Call, lines: &[(String, String)]) -> Option<OutboundBody> {
    let caller = caller_of(call);
    match kind {
        Kind::Final(status) => {
            let extra_headers = lines
                .iter()
                .map(|(n, v)| SipHeader { name: n.clone().into(), value: v.clone().into() })
                .collect();
            let opts = sip_message::generators::GenerateResponseOpts {
                to_tag: Some("a-tag".into()),
                extra_headers,
                ..Default::default()
            };
            sip_message::generators::generate_response(&caller, status, "Final", &opts)
                .ok()
                .map(OutboundBody::Response)
        }
        Kind::InDialog | Kind::NewRequest => {
            let mut draft = caller.thaw();
            if matches!(kind, Kind::InDialog) {
                draft = draft.set(caller.to().clone().with_tag("a-tag"));
            }
            for (n, v) in lines {
                draft = draft.push_raw(HeaderName::from(n.as_str()), v.clone());
            }
            draft.freeze().ok().map(OutboundBody::Request)
        }
    }
}

fn image(body: &OutboundBody) -> &[u8] {
    match body {
        OutboundBody::Request(r) => r.image(),
        OutboundBody::Response(r) => r.image(),
        _ => &[],
    }
}

fn headers(body: &OutboundBody) -> &[SipHeader] {
    match body {
        OutboundBody::Request(r) => r.headers(),
        OutboundBody::Response(r) => r.headers(),
        _ => &[],
    }
}

/// Lines of about `bytes` bytes as a message writes them: two under compact
/// names, then values at most [`BULK_VALUE`] long.
fn bulk(bytes: usize) -> Vec<(String, String)> {
    let compact = [("k", "timer"), ("u", "dialog")].map(|(n, v)| (n.to_string(), v.to_string()));
    let line = |n: usize, len: usize| (format!("X-Bulk-{n}"), "b".repeat(len.max(1)));
    let whole = BULK_VALUE + "X-Bulk-0: \r\n".len();
    let count = bytes / whole;
    let rest = (bytes % whole).saturating_sub("X-Bulk-0: \r\n".len());
    let lines = (0..count).map(|n| line(n, BULK_VALUE)).chain(std::iter::once(line(count, rest)));
    compact.into_iter().chain(lines).collect()
}

/// The message `case` draws, its bulk and pads in place; `None` where the
/// stack does not build it.
fn message(case: &Case, call: &Call) -> Option<OutboundBody> {
    let bound = case.limits.max_header_length;
    let mut lines: Vec<(String, String)> = case
        .lines
        .iter()
        .map(|(n, d, short, e)| (n.to_string(), value(sized(n, bound, *d, *short), *e)))
        .collect();
    if let Some(margin) = case.bulk {
        let size = image(&built(case.kind, call, &lines)?).len() as i64;
        let target = max_udp_payload(SocketAddr::from(LITERAL)) as i64 + margin;
        lines.extend(bulk(target.saturating_sub(size).max(0) as usize));
    }
    if let Some(over) = case.over {
        let head = header_block(image(&built(case.kind, call, &lines)?)).ok()?.lines as i64;
        let pads = (case.limits.max_header_lines as i64 + over - head).max(0) as usize;
        lines.extend((0..pads).map(|n| (format!("X-Pad-{n}"), "1".to_string())));
    }
    built(case.kind, call, &lines)
}

/// The edits `case` draws for the message carrying `lines`.
fn edits_of(case: &Case, lines: &[SipHeader]) -> Vec<Edit> {
    let bound = case.limits.max_header_length.min(case.limits.first_ingress.header_length);
    case.edits
        .iter()
        .map(|edit| match edit {
            DrawnEdit::Set(name, values) => {
                let lines =
                    values.iter().map(|(d, s, e)| value(sized(name, bound, *d, *s), *e)).collect();
                Edit::set(*name, lines)
            }
            DrawnEdit::Remove(name) => Edit::remove(*name),
            DrawnEdit::Restate(name) => Edit::set(*name, current(name, lines)),
            DrawnEdit::Twice(name) => {
                let now = current(name, lines);
                Edit::set(*name, now.iter().chain(&now).cloned().collect())
            }
            DrawnEdit::AsLong(name) => {
                let longest = lines.iter().map(|l| header_line_length(&l.name, &l.value)).max();
                let len = longest.unwrap_or(0).saturating_sub(header_line_length(name, ""));
                Edit::set(*name, vec![format!("w{}", "v".repeat(len.saturating_sub(1)))])
            }
        })
        .collect()
}

/// The values `lines` carries of the header `name` names, in order.
fn current(name: &str, lines: &[SipHeader]) -> Vec<String> {
    let name = HeaderName::from(name);
    lines
        .iter()
        .filter(|l| name.same_header(&HeaderName::from(l.name.as_str())))
        .map(|l| l.value.to_string())
        .collect()
}

/// Whether `edits`, the last of each header standing, are removals and
/// restatements alone on a message carrying `lines`: each a removal of a
/// header it does not carry, a statement of a header's current lines, or a
/// removal of a header freely restated other than `Reason`.
fn quiet(edits: &[Edit], lines: &[SipHeader]) -> bool {
    let mut standing: Vec<&Edit> = Vec::new();
    for edit in edits {
        let name = HeaderName::from(edit.name.as_str());
        standing.retain(|e| !name.same_header(&HeaderName::from(e.name.as_str())));
        standing.push(edit);
    }
    standing.iter().all(|edit| {
        let free = HeaderName::restatement_of(&edit.name) == Restatement::Free
            && !HeaderName::Reason.matches(&edit.name);
        edit.lines == current(&edit.name, lines) || (edit.lines.is_empty() && free)
    })
}

/// Whether the parser reads `image` under `limits`, a new request at first
/// ingress too, its head lines held there only where `head_lines` says so.
fn reads(image: &[u8], limits: &SipParserLimits, new_request: bool, head_lines: bool) -> bool {
    let mut limits = limits.clone();
    if !head_lines {
        limits.first_ingress.header_lines = usize::MAX;
    }
    let parser = CustomParser::ingress(limits);
    match parser.parse(image) {
        Ok(SipMessage::Request(req)) if new_request => parser.first_ingress_refusal(&req).is_none(),
        Ok(_) => true,
        Err(_) => false,
    }
}

/// `limits` with no bound on a line or on the lines of a head.
fn open(limits: &SipParserLimits) -> SipParserLimits {
    let mut wide = limits.clone();
    wide.max_header_length = usize::MAX;
    wide.max_header_lines = usize::MAX;
    wide.first_ingress.header_length = usize::MAX;
    wide.first_ingress.header_lines = usize::MAX;
    wide
}

/// The least bound `set` can put on `limits` for the parser to read `image`,
/// up to `max`.
fn least(
    image: &[u8],
    limits: &SipParserLimits,
    new_request: bool,
    set: fn(&mut SipParserLimits, usize),
) -> usize {
    let reads_at = |bound: usize| {
        let mut wide = open(limits);
        set(&mut wide, bound);
        reads(image, &wide, new_request, true)
    };
    let (mut low, mut high) = (0usize, 1usize << 20);
    while low < high {
        let mid = low + (high - low) / 2;
        if reads_at(mid) {
            high = mid;
        } else {
            low = mid + 1;
        }
    }
    low
}

/// `limits` widened to what the message whose bytes are `built` measures.
fn widened(built: &[u8], limits: &SipParserLimits, new_request: bool) -> SipParserLimits {
    let lines = header_block(built).map_or(0, |b| b.lines);
    let line = least(built, limits, new_request, |l, n| l.max_header_length = n);
    let first = least(built, limits, new_request, |l, n| l.first_ingress.header_length = n);
    let mut wide = limits.clone();
    wide.max_header_length = wide.max_header_length.max(line);
    wide.max_header_lines = wide.max_header_lines.max(lines);
    wide.first_ingress.header_length = wide.first_ingress.header_length.max(first);
    wide.first_ingress.header_lines = wide.first_ingress.header_lines.max(lines);
    wide
}

/// The lines the parser reads of `image` under no bound on a line or a head.
fn read_lines(image: &[u8], limits: &SipParserLimits) -> Vec<SipHeader> {
    match CustomParser::ingress(open(limits)).parse(image) {
        Ok(SipMessage::Request(r)) => r.headers().to_vec(),
        Ok(SipMessage::Response(r)) => r.headers().to_vec(),
        Err(_) => Vec::new(),
    }
}

/// The lines of `sent` past `bound`, each paired with a line of `as_built`
/// of the same header with the same value, one to one; the first one left
/// unpaired, if any.
fn uncarried(sent: &[SipHeader], as_built: &[SipHeader], bound: usize) -> Option<SipHeader> {
    let past = |l: &&SipHeader| header_line_length(&l.name, &l.value) > bound;
    let mut pool: Vec<Option<&SipHeader>> = as_built.iter().filter(past).map(Some).collect();
    for line in sent.iter().filter(past) {
        let name = HeaderName::from(line.name.as_str());
        let same = |b: &&mut Option<&SipHeader>| {
            b.is_some_and(|b| {
                name.same_header(&HeaderName::from(b.name.as_str())) && b.value == line.value
            })
        };
        match pool.iter_mut().find(same) {
            Some(slot) => *slot = None,
            None => return Some(line.clone()),
        }
    }
    None
}

/// What became of a drawn case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Outcome {
    /// The stack does not build the drawn message.
    Unbuilt,
    Discarded,
    Unchanged,
    /// The copy reads under the node's limits.
    Reads,
    /// The copy and the message as built fail the node's limits; the copy
    /// reads under them widened to the message's own measure.
    NoWorse,
}

/// What a case reached besides its outcome.
#[derive(Debug, Clone, Copy, Default)]
struct Reached {
    /// Removals and restatements alone on a message built past the head-line
    /// bound.
    quiet_past_the_head: bool,
    /// A restatement of a header carrying a line past the line bound.
    long_restated: bool,
    /// A changed copy carrying a line past the line bound.
    carried_past_the_bound: bool,
    /// A message within 4 KB of the largest UDP payload toward an IP literal.
    near_the_datagram: bool,
    /// Removals and restatements alone on a message built past the largest
    /// UDP payload under a compact name, toward an IP literal.
    quiet_past_the_datagram: bool,
    /// Removals and restatements alone naming an absent `Reason` on the
    /// stack's own `503` to the caller's INVITE, which takes none.
    absent_reason_untaken: bool,
}

/// The case judged by the parser, and what became of it.
fn judged(case: Case) -> Result<(Outcome, Reached), TestCaseError> {
    let mut config = super::tests::config_with(drawn);
    config.parser_limits = case.limits.clone();
    let limits = &case.limits;
    let call = call_of(&config, "drawn");
    let Some(body) = message(&case, &call) else {
        return Ok((Outcome::Unbuilt, Reached::default()));
    };
    let new_request = matches!(case.kind, Kind::NewRequest);
    let line_bound = if new_request {
        limits.max_header_length.min(limits.first_ingress.header_length)
    } else {
        limits.max_header_length
    };
    let as_built = image(&body).to_vec();
    let edits = edits_of(&case, headers(&body));
    let quiet = quiet(&edits, headers(&body));
    let head = header_block(&as_built).map_or(0, |b| b.lines);
    let past = |l: &SipHeader| header_line_length(&l.name, &l.value) > line_bound;
    let datagram = max_udp_payload(SocketAddr::from(LITERAL));
    let compact = headers(&body).iter().any(|l| l.name.len() == 1);
    let unedited = match &body {
        OutboundBody::Request(r) => r.thaw().freeze().map(|r| r.image().len()).ok(),
        OutboundBody::Response(r) => r.thaw().freeze().map(|r| r.image().len()).ok(),
        _ => None,
    };
    let names_reason = edits.iter().any(|e| HeaderName::Reason.matches(&e.name));
    let reached = Reached {
        quiet_past_the_datagram: quiet && case.literal && compact && as_built.len() > datagram,
        absent_reason_untaken: quiet
            && case.authored
            && matches!(case.kind, Kind::Final(503))
            && names_reason,
        quiet_past_the_head: quiet && head > limits.max_header_lines,
        long_restated: case.edits.iter().any(|e| match e {
            DrawnEdit::Restate(name) => {
                let name = HeaderName::from(*name);
                headers(&body).iter().any(|l| name.matches(&l.name) && past(l))
            }
            _ => false,
        }),
        carried_past_the_bound: false,
        near_the_datagram: case.literal && as_built.len() + 4_096 > datagram,
    };
    DRAWN.with(|d| *d.borrow_mut() = edits);
    let provenance = if case.authored { Provenance::Authored } else { Provenance::Relayed };
    let mut sending = effect(body, provenance);
    if !case.literal {
        sending.destination = ("proxy.example.com".into(), LITERAL.1);
    }
    JUDGED.with(|judged| judged.set(None));
    let result = rewritten(call, vec![sending], &config);
    let sent = image(&result.effects.outbound[0].body).to_vec();
    let discarded = noted(&result).iter().any(|n| n.note == DISCARDED);
    if let Some(judged) = JUDGED.with(Cell::take) {
        prop_assert_eq!(judged, !discarded, "the point's judgement is the landing pass's");
    }
    if discarded {
        prop_assert_eq!(&sent, &as_built, "a discard leaves the message as built");
        prop_assert!(
            !quiet,
            "removals and restatements alone are discarded: {}",
            String::from_utf8_lossy(&as_built)
        );
        return Ok((Outcome::Discarded, reached));
    }
    if sent == as_built {
        return Ok((Outcome::Unchanged, reached));
    }
    let sent_lines = read_lines(&sent, limits);
    let uncarried = uncarried(&sent_lines, &read_lines(&as_built, limits), line_bound);
    prop_assert!(
        uncarried.is_none(),
        "a line past the bound {line_bound} the message as built does not carry: {uncarried:?}"
    );
    if case.literal {
        let most = datagram.max(unedited.unwrap_or(0)).max(as_built.len());
        prop_assert!(sent.len() <= most, "{} bytes past the datagram {most}", sent.len());
    }
    let reached = Reached { carried_past_the_bound: sent_lines.iter().any(past), ..reached };
    let head_lines = crate::rules::relay::head_bound(&config).is_some();
    if reads(&sent, limits, new_request, head_lines) {
        return Ok((Outcome::Reads, reached));
    }
    prop_assert!(
        !reads(&as_built, limits, new_request, head_lines),
        "the copy fails limits the message as built met: {}",
        String::from_utf8_lossy(&sent)
    );
    let wide = widened(&as_built, limits, new_request);
    prop_assert!(
        reads(&sent, &wide, new_request, head_lines),
        "the copy fails the limits by more than the message as built: {}",
        String::from_utf8_lossy(&sent)
    );
    Ok((Outcome::NoWorse, reached))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2048, ..ProptestConfig::default() })]

    #[test]
    fn what_leaves_reads_under_the_parsers_limits(case in case()) {
        judged(case)?;
    }
}

/// The property reaches every outcome and every class of case its oracles
/// judge: a run of drawn cases holds messages the stack does not build,
/// discards, edit sets that change nothing, copies that read, copies of
/// messages built past a bound that fail it by no more, removals and
/// restatements alone on a message past the head-line bound, a restatement
/// of a long line, a changed copy carrying a long line, a message about the
/// largest UDP payload toward an IP literal, removals and restatements alone
/// on one past it under compact names, and on the stack's own `503` naming
/// an absent `Reason`.
#[test]
fn the_property_reaches_every_outcome() {
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let mut seen = std::collections::BTreeSet::new();
    let mut counts = [0usize; 6];
    for _ in 0..1024 {
        let drawn = case().new_tree(&mut runner).expect("a case").current();
        let (outcome, reached) = judged(drawn).expect("the property holds");
        seen.insert(outcome);
        let flags = [
            reached.quiet_past_the_head,
            reached.long_restated,
            reached.carried_past_the_bound,
            reached.near_the_datagram,
            reached.quiet_past_the_datagram,
            reached.absent_reason_untaken,
        ];
        for (count, flag) in counts.iter_mut().zip(flags) {
            *count += usize::from(flag);
        }
    }
    let every = [
        Outcome::Unbuilt,
        Outcome::Discarded,
        Outcome::Unchanged,
        Outcome::Reads,
        Outcome::NoWorse,
    ];
    assert_eq!(seen.into_iter().collect::<Vec<_>>(), every);
    assert!(counts.iter().all(|&n| n >= 8), "each class of case reached: {counts:?}");
}
