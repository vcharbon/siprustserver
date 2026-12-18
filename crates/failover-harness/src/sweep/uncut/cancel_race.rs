//! A CANCEL crossing the answer (RFC 3261 §9.1), widened by the detection
//! time of an unannounced kill: what the uncut run of a cancelled call
//! becomes when the callee's 2xx wins, seen from either side.
//!
//! - Both sides: the caller's INVITE draws the 2xx where it drew the 487,
//!   the caller ends the call at once with a BYE, and the callee is sent the
//!   ACK and that BYE where it was sent the CANCEL; the call's one CDR says
//!   the callee answered and the caller hung up.
//! - The callee's side alone: the caller keeps its 487, the callee is sent
//!   the ACK of its 2xx and a BYE, its CANCEL never sent; the CDR keeps the
//!   caller's cancel and says the callee answered.

use std::collections::BTreeMap;

use call::{LegDisposition, TerminationCause};
use sip_net_testkit::Kind;

use super::observed::Disposition;
use super::transcript::{Token, Transcript};

/// The uncut run's transcripts and CDRs.
pub(super) type Expected = (BTreeMap<String, Transcript>, BTreeMap<String, Vec<Disposition>>);

/// The uncut run's transcripts and CDRs once the cancelled INVITE is
/// answered, on both sides then on the callee's alone; empty when no
/// party's INVITE was cancelled.
pub(super) fn crossed(
    parties: &BTreeMap<String, Transcript>,
    cdrs: &BTreeMap<String, Vec<Disposition>>,
) -> Vec<Expected> {
    let both = crossed_on(parties, cdrs, true);
    let callee = crossed_on(parties, cdrs, false);
    both.into_iter().chain(callee).collect()
}

/// The uncut run once the callee's 2xx wins at the callee, and at the
/// caller too when `caller_answered`.
fn crossed_on(
    parties: &BTreeMap<String, Transcript>,
    cdrs: &BTreeMap<String, Vec<Disposition>>,
    caller_answered: bool,
) -> Option<Expected> {
    let mut parties = parties.clone();
    let caller = parties.values_mut().find_map(|t| cancelled_invite(t).map(|at| (t, at)))?;
    if caller_answered {
        answer_the_caller(caller.0, caller.1);
    }
    let callee = parties.values_mut().find_map(|t| cancel_sent(t).map(|at| (t, at)))?;
    release_the_callee(callee.0, callee.1);
    let cdrs = cdrs
        .iter()
        .map(|(incarnation, records)| {
            (incarnation.clone(), records.iter().map(|d| answered(d, caller_answered)).collect())
        })
        .collect();
    Some((parties, cdrs))
}

/// Where the caller's INVITE drew its 487.
fn cancelled_invite(t: &Transcript) -> Option<usize> {
    t.responses.iter().position(|r| r.status() == Some(487) && r.method == "INVITE")
}

/// Where the callee was sent the CANCEL.
fn cancel_sent(t: &Transcript) -> Option<usize> {
    t.requests.iter().position(|r| r.is_request("CANCEL"))
}

/// The INVITE's 487 becomes its 2xx; the CANCEL's 200 may not come, since
/// the caller cancels only once it hears the callee ring; the caller's BYE
/// draws its 200.
fn answer_the_caller(t: &mut Transcript, at: usize) {
    let invite = t.responses[at].clone();
    t.responses[at].kind = Kind::Response(200);
    for r in &mut t.responses {
        if r.method == "CANCEL" && r.cseq == invite.cseq && r.stream == invite.stream {
            r.optional = true;
        }
    }
    t.responses.push(Token {
        method: "BYE".into(),
        cseq: invite.cseq + 1,
        ..t.responses[at].clone()
    });
    t.order_responses();
}

/// The callee's CANCEL may not come; the ACK, now of its 2xx, is followed by
/// the caller's BYE.
fn release_the_callee(t: &mut Transcript, at: usize) {
    t.requests[at].optional = true;
    let cancel = &t.requests[at];
    let ack = t.requests[at..]
        .iter()
        .position(|r| r.is_request("ACK") && r.cseq == cancel.cseq && r.call == cancel.call)
        .map(|k| at + k);
    if let Some(ack) = ack {
        let bye = Token {
            kind: Kind::Request("BYE".into()),
            method: "BYE".into(),
            cseq: t.requests[ack].cseq + 1,
            ..t.requests[ack].clone()
        };
        t.requests.insert(ack + 1, bye);
    }
}

/// A cancelled call's CDR once the callee answered, and the caller hung up
/// when `caller_answered`.
fn answered(d: &Disposition, caller_answered: bool) -> Disposition {
    let ended = match d.ended {
        Some(TerminationCause::RemoteCancel) if caller_answered => {
            Some(TerminationCause::RemoteBye)
        }
        other => other,
    };
    let b_legs = d
        .b_legs
        .iter()
        .map(|&(state, disposition)| match disposition {
            LegDisposition::Rejected => (state, LegDisposition::Bridged),
            other => (state, other),
        })
        .collect();
    Disposition { ended, a_leg: d.a_leg, b_legs }
}
