//! The as-sent deviations: `stated-lines`, a
//! composed message whose tier-1 lines the document states or leaves out, and
//! `raw-message`, a datagram the document holds whole. What one may ask is
//! judged here alone, for lint and the interpreter's plan both.
//!
//! Each goes out as one datagram. Over a stream, a `Content-Length` other than
//! the body's moves where the peer reads the next message: unsupported.

use sip_message::{sniff, HeaderName};

use crate::accessor::Accessor;
use crate::deviation::{Deviation, RAW_MESSAGE, START_LINE, STATED_LINES};
use crate::flow::{Op, Step};
use crate::msg::MsgSpec;
use crate::tiers;
use crate::PivotV3;

/// One way an as-sent deviation asks for what no emission gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Misuse {
    /// The lint rule it breaks.
    pub rule: &'static str,
    /// What is wrong.
    pub message: String,
    /// What to change.
    pub hint: &'static str,
}

/// Whether `kind` states a message as it goes on the wire.
pub fn is_as_sent(kind: &str) -> bool {
    kind == STATED_LINES || kind == RAW_MESSAGE
}

/// What a raw resource writes for a `$` that opens no accessor: `${$}{` is a
/// literal `${`.
pub const LITERAL_DOLLAR: &str = "${$}";

/// One piece of a raw resource, in its order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece<'a> {
    /// Bytes that go out as stored.
    Bytes(&'a [u8]),
    /// A `${…}` the run resolves, or why it is none.
    Accessor(Result<Accessor, String>),
}

/// The header block of a raw resource, its empty line included, and its body:
/// the body is resolved first, so the block alone may read its length.
pub fn head_and_body(stored: &[u8]) -> (&[u8], &[u8]) {
    stored.split_at(sniff::head_end(stored).unwrap_or(stored.len()))
}

/// The pieces of `raw`, any bytes: every `${` opens an accessor but the one of
/// [`LITERAL_DOLLAR`].
pub fn pieces(raw: &[u8]) -> Vec<Piece<'_>> {
    let mut out = Vec::new();
    let mut rest = raw;
    while let Some(start) = rest.windows(2).position(|pair| pair == b"${") {
        let (before, opened) = rest.split_at(start);
        if !before.is_empty() {
            out.push(Piece::Bytes(before));
        }
        if let Some(after) = opened.strip_prefix(LITERAL_DOLLAR.as_bytes()) {
            out.push(Piece::Bytes(b"$"));
            rest = after;
            continue;
        }
        let close = opened.iter().position(|&byte| byte == b'}');
        let (token, after) = opened.split_at(close.map_or(opened.len(), |at| at + 1));
        out.push(Piece::Accessor(String::from_utf8_lossy(token).parse()));
        rest = after;
    }
    if !rest.is_empty() {
        out.push(Piece::Bytes(rest));
    }
    out
}

/// Every misuse of `deviation` in `document`, an entry of any kind that carries
/// an as-sent payload included.
pub fn misuses(document: &PivotV3, deviation: &Deviation) -> Vec<Misuse> {
    let mut out = payload(deviation);
    if !is_as_sent(&deviation.kind) {
        return out;
    }
    let steps = document.steps();
    let step = deviation.step.as_deref().and_then(|id| steps.iter().find(|s| s.id == id));
    match step {
        Some(step) if step.op == Op::Send => {
            out.extend(combined(document, deviation));
            if deviation.kind == RAW_MESSAGE {
                out.extend(raw_step(step));
            }
        }
        _ => out.push(Misuse {
            rule: "deviation/as-sent-not-a-send",
            message: format!("`{}` names no step that sends", deviation.kind),
            hint: "point `step` at the `send` whose message it states",
        }),
    }
    if deviation.kind == STATED_LINES {
        out.extend(line_names(deviation));
    }
    out
}

/// The payload fields held against the kind that reads them.
fn payload(deviation: &Deviation) -> Vec<Misuse> {
    let lines = !deviation.lines.is_empty() || !deviation.omit.is_empty();
    let raw = deviation.reference.is_some();
    let (states_own, states_other) = match deviation.kind.as_str() {
        STATED_LINES => (lines, raw),
        RAW_MESSAGE => (raw, lines),
        _ => (true, lines || raw),
    };
    let mut out = Vec::new();
    if !states_own {
        out.push(Misuse {
            rule: "deviation/as-sent-payload-missing",
            message: format!("`{}` states nothing to send", deviation.kind),
            hint: "state `lines` or `omit` on a `stated-lines`, `ref` on a `raw-message`",
        });
    }
    if states_other {
        out.push(Misuse {
            rule: "deviation/as-sent-payload-unread",
            message: format!("`{}` states a payload its kind never reads", deviation.kind),
            hint: "`lines` and `omit` belong to `stated-lines`, `ref` to `raw-message`",
        });
    }
    out
}

/// What a raw step may not state beside the datagram.
fn raw_step(step: &Step) -> Vec<Misuse> {
    let msg = &step.msg;
    let discriminator = MsgSpec {
        method: msg.method.clone(),
        status: msg.status,
        cseq_method: msg.cseq_method.clone(),
        ..MsgSpec::default()
    };
    let mut out = Vec::new();
    if step.auto || step.retransmits.is_some() {
        out.push(Misuse {
            rule: "deviation/raw-message-stack-owned",
            message: format!("step {:?} is an automatic or states `retransmits`", step.id),
            hint: "a raw datagram goes out once, from a scripted step; state each copy as a step",
        });
    }
    if *msg != discriminator {
        out.push(Misuse {
            rule: "deviation/raw-message-content",
            message: format!("step {:?} states content the raw datagram replaces", step.id),
            hint: "keep `method`, or `status` and `cseq-method`, in `msg`, and the rest in the resource",
        });
    }
    out
}

/// Another deviation of the step that the as-sent one leaves without effect,
/// or that contradicts it.
fn combined(document: &PivotV3, deviation: &Deviation) -> Option<Misuse> {
    let states_cseq = deviation.lines.iter().map(|line| line.name.as_str());
    let states_cseq =
        states_cseq.chain(deviation.omit.iter().map(String::as_str)).any(|n| same(n, "CSeq"));
    let other = document.deviations.iter().find(|other| {
        other.id != deviation.id
            && other.step == deviation.step
            && (deviation.kind == RAW_MESSAGE
                || is_as_sent(&other.kind)
                || other.kind == "suppress-auto"
                || (other.kind == "cseq-override" && states_cseq))
    })?;
    Some(Misuse {
        rule: "deviation/as-sent-combined",
        message: format!(
            "`{}` {:?} and `{}` {:?} state one message",
            deviation.kind, deviation.id, other.kind, other.id
        ),
        hint: "state the whole message in one deviation",
    })
}

/// The names of a `stated-lines` held to the lines the stack owns.
fn line_names(deviation: &Deviation) -> Vec<Misuse> {
    let owned: Vec<String> =
        tiers::tier_data().tier1_omitted.into_iter().map(|header| header.name).collect();
    let tier1 = |name: &str| owned.iter().any(|header| same(header, name));
    let stated = deviation.lines.iter().map(|line| line.name.as_str());
    let mut out: Vec<Misuse> = stated
        .filter(|name| *name != START_LINE)
        .chain(deviation.omit.iter().map(String::as_str))
        .filter(|name| !tier1(name))
        .map(|name| Misuse {
            rule: "deviation/line-not-tier1",
            message: format!("{name:?} is no line the stack writes on its own"),
            hint: "state any other header in `msg.headers`, or leave it out there; a message with no start line is a `raw-message`",
        })
        .collect();
    for name in &deviation.omit {
        if deviation.lines.iter().any(|line| same(&line.name, name)) {
            out.push(Misuse {
                rule: "deviation/line-stated-and-omitted",
                message: format!("{name:?} is both stated and left out"),
                hint: "keep one of the two",
            });
        }
    }
    if deviation.lines.iter().filter(|line| line.name == START_LINE).count() > 1 {
        out.push(Misuse {
            rule: "deviation/start-line-twice",
            message: "the start line is stated twice".into(),
            hint: "a message has one start line",
        });
    }
    out
}

/// Whether two spellings name one header, compact forms included.
fn same(one: &str, other: &str) -> bool {
    HeaderName::from(one).same_header(&HeaderName::from(other))
}
