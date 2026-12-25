//! A send its party's stack refuses to build, decided from the document alone
//! with the stack's own readers (`sip-message` drafts and header types):
//!
//! - `send/header-unreadable`: a stated header line the freeze refuses read
//!   alone in an otherwise complete message, or a stated Max-Forwards that is
//!   no 0–255 hop count (RFC 3261 §20.22);
//! - `send/header-repeated`: a single-valued header stated on two lines
//!   (RFC 3261 §7.3.1);
//! - `send/rseq-missing`: a 101–199 requiring 100rel that states no RSeq,
//!   which the stack never invents (RFC 3262 §3);
//! - `send/cseq-override-on-absorbed-ack`: a `cseq-override` on the ACK to a
//!   non-2xx final, which the INVITE client transaction composes (RFC 3261
//!   §17.1.1.3).
//!
//! A value composed from `${…}` accessors is resolved at run time and not
//! read here, nor is a header a `malformed-header` deviation of the step names.

use sip_message::draft::{IncompleteDraft, RequestDraft};
use sip_message::header::{self, CSeq, HeaderName, HeaderValue, MaxForwards, Uri, Via};
use sip_message::{Method, SipStr};

use crate::flow::{Op, Step};
use crate::lint::{at, Index, Report};
use crate::msg::Header;

pub(super) fn check(index: &Index<'_>, report: &mut Report) {
    let malformed = |step: &Step, name: &str| {
        index.pivot.deviations.iter().any(|d| {
            d.kind == "malformed-header"
                && d.step.as_deref() == Some(step.id.as_str())
                && d.header.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(name))
        })
    };
    let mut finals: std::collections::BTreeMap<&str, u16> = std::collections::BTreeMap::new();
    for (_, step) in index.all_steps() {
        if let Some(status) = invite_final(step) {
            finals.insert(step.leg.as_str(), status);
        }
        if step.op != Op::Send {
            continue;
        }
        let path = at("flow", &step.id);
        let stated: Vec<&Header> = (step.msg.headers.iter())
            .filter(|h| !h.value.contains("${") && !malformed(step, &h.name))
            .collect();
        for h in &stated {
            if let Some(why) = unreadable(h) {
                report.error(
                    "send/header-unreadable",
                    &path,
                    format!("leg {:?} states {}: {:?}, which its stack refuses: {why}", step.leg, h.name, h.value),
                    "state the header as the capture carried it, or declare a `malformed-header` deviation naming it",
                );
            }
        }
        if let Some(name) = repeated(&stated) {
            report.error(
                "send/header-repeated",
                &path,
                format!("leg {:?} states the single-valued {name} on two lines", step.leg),
                "state it once (RFC 3261 §7.3.1)",
            );
        }
        if rseq_missing(step) {
            report.error(
                "send/rseq-missing",
                &path,
                format!(
                    "leg {:?} sends a reliable {} with no RSeq",
                    step.leg,
                    step.msg.status.unwrap_or(0)
                ),
                "state the RSeq the provisional carried (RFC 3262 §3)",
            );
        }
        if overrides_cseq(index, step) && finals.get(step.leg.as_str()).is_some_and(|s| *s >= 300) {
            report.error(
                "send/cseq-override-on-absorbed-ack",
                &path,
                format!("leg {:?} overrides the CSeq of the ACK to a non-2xx final", step.leg),
                "the INVITE client transaction composes that ACK (RFC 3261 §17.1.1.3): drop the override",
            );
        }
    }
}

/// The status of a final to an INVITE the step's leg receives.
fn invite_final(step: &Step) -> Option<u16> {
    let invite = step.msg.cseq_method.as_deref().is_none_or(|m| m.eq_ignore_ascii_case("INVITE"));
    (step.op == Op::Expect && invite).then_some(step.msg.status?).filter(|s| *s >= 200)
}

/// A complete request carrying nothing but its mandatory lines.
fn bare() -> RequestDraft {
    RequestDraft::new(Method::Options, Uri::sip("example.com"))
        .push(Via::udp("192.0.2.1", 5060))
        .set(MaxForwards::new(70))
        .push_raw(HeaderName::From, SipStr::from_static("<sip:a@example.com>;tag=1"))
        .push_raw(HeaderName::To, SipStr::from_static("<sip:b@example.com>"))
        .push_raw(HeaderName::CallId, SipStr::from_static("lint"))
        .set(CSeq::new(1, Method::Options))
}

/// Why the stack refuses the stated line `h`, where it does. The mandatory
/// lines the stack writes itself are not read, Max-Forwards aside, which it
/// reads as a hop count.
fn unreadable(h: &Header) -> Option<String> {
    let name = HeaderName::from(h.name.as_str());
    if name == HeaderName::MaxForwards {
        return MaxForwards::parse(&SipStr::owned(h.value.trim())).err().map(|e| e.to_string());
    }
    if [HeaderName::Via, HeaderName::From, HeaderName::To, HeaderName::CallId, HeaderName::CSeq]
        .contains(&name)
    {
        return None;
    }
    match bare()
        .push_raw(HeaderName::Other(SipStr::owned(&h.name)), SipStr::owned(&h.value))
        .freeze()
    {
        Err(e @ (IncompleteDraft::Unreadable(_) | IncompleteDraft::Unwritable(_))) => {
            Some(e.to_string())
        }
        _ => None,
    }
}

/// The first single-valued header `stated` carries on two lines.
fn repeated(stated: &[&Header]) -> Option<String> {
    stated.iter().enumerate().find_map(|(i, h)| {
        let name = HeaderName::from(h.name.as_str());
        let twice = stated[i + 1..].iter().any(|o| HeaderName::from(o.name.as_str()) == name);
        (twice && header::is_single_valued(&name)).then(|| h.name.clone())
    })
}

/// A 101–199 send whose stated Require names 100rel and that states no RSeq.
fn rseq_missing(step: &Step) -> bool {
    let named = |h: &Header, n: &str| HeaderName::from(h.name.as_str()) == HeaderName::from(n);
    step.msg.status.is_some_and(|s| (101..200).contains(&s))
        && step.msg.headers.iter().any(|h| {
            named(h, "Require")
                && h.value.split(',').any(|t| t.trim().eq_ignore_ascii_case("100rel"))
        })
        && !step.msg.headers.iter().any(|h| named(h, "RSeq"))
}

/// An ACK send a `cseq-override` deviation names.
fn overrides_cseq(index: &Index<'_>, step: &Step) -> bool {
    step.msg.method.as_deref().is_some_and(|m| m.eq_ignore_ascii_case("ACK"))
        && index
            .pivot
            .deviations
            .iter()
            .any(|d| d.kind == "cseq-override" && d.step.as_deref() == Some(step.id.as_str()))
}
