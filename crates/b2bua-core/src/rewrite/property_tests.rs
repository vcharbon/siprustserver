//! The rewrite pass judged by the stack's own parser. For a drawn message (a
//! final, an in-dialog request, a new request; lines under, at and over the
//! node's bounds, compact names) and a drawn edit set (sets and removals of
//! present and absent headers; values edged with every Unicode white-space
//! character, CR, LF and NUL, sized at the bounds): a message that leaves
//! changed reads under the node's limits, or the message as built already
//! failed them and the copy reads under limits widened to the message's own
//! measure; a message whose edits are discarded leaves byte for byte as built.

use std::cell::RefCell;

use proptest::prelude::*;
use proptest::strategy::ValueTree;
use sip_message::parser::custom::scanner::header_block;
use sip_message::parser::custom::CustomParser;
use sip_message::{FirstIngressBound, SipHeader, SipMessage, SipParser, SipParserLimits};

use super::tests::{call_of, effect, noted, rewritten};
use super::*;
use crate::test_call::caller_of;

thread_local! {
    static DRAWN: RefCell<Vec<Edit>> = const { RefCell::new(Vec::new()) };
}

/// The drawn edit set, on every message.
fn drawn(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: DRAWN.with(|d| d.borrow().clone()), notes: Vec::new() }
}

/// Every character Unicode names white space, and the control bytes a value
/// must never carry.
const EDGES: &[char] = &[
    '\u{0}', '\u{9}', '\u{a}', '\u{b}', '\u{c}', '\u{d}', '\u{20}', '\u{85}', '\u{a0}', '\u{1680}',
    '\u{2000}', '\u{2001}', '\u{2002}', '\u{2003}', '\u{2004}', '\u{2005}', '\u{2006}', '\u{2007}',
    '\u{2008}', '\u{2009}', '\u{200a}', '\u{2028}', '\u{2029}', '\u{202f}', '\u{205f}', '\u{3000}',
];

/// The names lines and edits are drawn from: extension names in two casings,
/// a known header by its long and its compact name, a header no built
/// message takes, and `Reason`.
const NAMES: &[&str] = &["X-A", "x-a", "X-Secret", "Subject", "s", "Reason", "Via", "X-New"];

/// The names a message as built carries beside its own.
const LINE_NAMES: &[&str] = &["X-A", "X-Secret", "Subject", "s", "X-Long"];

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

/// A drawn edit: a set (or a removal), the name, the values it sets.
type DrawnEdit = (bool, &'static str, Vec<DrawnValue>);

fn line() -> impl Strategy<Value = Drawn> {
    (prop::sample::select(LINE_NAMES), -2i64..=2, any::<bool>(), edge())
}

fn edit() -> impl Strategy<Value = DrawnEdit> {
    (
        any::<bool>(),
        prop::sample::select(NAMES),
        prop::collection::vec((-2i64..=2, any::<bool>(), edge()), 1..=2),
    )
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
                draft =
                    draft.push_raw(sip_message::header::HeaderName::from(n.as_str()), v.clone());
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

/// The least bound `set` can put on `limits` for the parser to read `image`,
/// up to `max`.
fn least(
    image: &[u8],
    limits: &SipParserLimits,
    new_request: bool,
    set: fn(&mut SipParserLimits, usize),
) -> usize {
    let open = |bound: usize| {
        let mut wide = limits.clone();
        wide.max_header_length = usize::MAX;
        wide.max_header_lines = usize::MAX;
        wide.first_ingress.header_length = usize::MAX;
        wide.first_ingress.header_lines = usize::MAX;
        set(&mut wide, bound);
        reads(image, &wide, new_request, true)
    };
    let (mut low, mut high) = (0usize, 1usize << 20);
    while low < high {
        let mid = low + (high - low) / 2;
        if open(mid) {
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

/// One drawn case: the message's kind, the node's limits, the message's own
/// lines, how far short of the head-line bound its pads stop (none at 0),
/// and the edit set.
type Case = (Kind, SipParserLimits, Vec<Drawn>, usize, Vec<DrawnEdit>);

fn case() -> impl Strategy<Value = Case> {
    (
        kind(),
        limits(),
        prop::collection::vec(line(), 0..=4),
        prop::sample::select(vec![0usize, 10, 12, 14]),
        prop::collection::vec(edit(), 0..=4),
    )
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

/// The case judged by the parser, and what became of it.
fn judged(case: Case) -> Result<Outcome, TestCaseError> {
    let (kind, limits, drawn_lines, pads, drawn_edits) = case;
    {
        let mut config = super::tests::config_with(drawn);
        config.parser_limits = limits.clone();
        let call = call_of(&config, "drawn");
        let mut lines: Vec<(String, String)> = drawn_lines
            .iter()
            .map(|(n, d, short, e)| {
                (n.to_string(), value(sized(n, limits.max_header_length, *d, *short), *e))
            })
            .collect();
        let pad_count = if pads == 0 { 0 } else { limits.max_header_lines.saturating_sub(pads) };
        lines.extend((0..pad_count).map(|n| (format!("X-Pad-{n}"), "1".to_string())));
        let edits: Vec<Edit> = drawn_edits
            .iter()
            .map(|(set, name, values)| {
                if *set {
                    let bound = limits.max_header_length.min(limits.first_ingress.header_length);
                    let lines = values
                        .iter()
                        .map(|(d, short, e)| value(sized(name, bound, *d, *short), *e))
                        .collect();
                    Edit::set(*name, lines)
                } else {
                    Edit::remove(*name)
                }
            })
            .collect();
        let Some(body) = built(kind, &call, &lines) else { return Ok(Outcome::Unbuilt) };
        let as_built = image(&body).to_vec();
        DRAWN.with(|d| *d.borrow_mut() = edits);
        let result = rewritten(call, vec![effect(body, Provenance::Relayed)], &config);
        let sent = image(&result.effects.outbound[0].body).to_vec();
        let discarded = noted(&result).iter().any(|n| n.note == DISCARDED);
        if discarded {
            prop_assert_eq!(&sent, &as_built, "a discard leaves the message as built");
            return Ok(Outcome::Discarded);
        }
        if sent == as_built {
            return Ok(Outcome::Unchanged);
        }
        let new_request = matches!(kind, Kind::NewRequest);
        let head_lines = crate::rules::relay::head_bound(&config).is_some();
        if reads(&sent, &limits, new_request, head_lines) {
            return Ok(Outcome::Reads);
        }
        prop_assert!(
            !reads(&as_built, &limits, new_request, head_lines),
            "the copy fails limits the message as built met: {}",
            String::from_utf8_lossy(&sent)
        );
        let wide = widened(&as_built, &limits, new_request);
        prop_assert!(
            reads(&sent, &wide, new_request, head_lines),
            "the copy fails the limits by more than the message as built: {}",
            String::from_utf8_lossy(&sent)
        );
        Ok(Outcome::NoWorse)
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn what_leaves_reads_under_the_parsers_limits(case in case()) {
        judged(case)?;
    }
}

/// The property reaches every outcome: a run of drawn cases holds messages
/// the stack does not build, discards, edit sets that change nothing, copies
/// that read, and copies of messages built past a bound that fail it by no
/// more.
#[test]
fn the_property_reaches_every_outcome() {
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..1024 {
        let drawn = case().new_tree(&mut runner).expect("a case").current();
        seen.insert(judged(drawn).expect("the property holds"));
    }
    let every = [
        Outcome::Unbuilt,
        Outcome::Discarded,
        Outcome::Unchanged,
        Outcome::Reads,
        Outcome::NoWorse,
    ];
    assert_eq!(seen.into_iter().collect::<Vec<_>>(), every);
}
