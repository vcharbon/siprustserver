//! What a response's top Via says about where it goes: the hop it answers
//! (RFC 3261 §18.2.2) and the `rport` bargain struck on it (RFC 3581).
//!
//! **`rport-echo`: the occasion is a RESPONSE, paired to its request by its
//! transaction.** §4 makes the duty conditional: only a request whose top Via
//! carried a BARE `;rport` asks for anything, so a response is judged only on a
//! transaction this vantage saw the same UAC open with that ask, the UAC named
//! by the socket its request left from (`Sides`).
//! Everything else opens no occasion at all.
//!
//! **The four states of the parameter are kept apart** ([`sniff::ViaRport`]):
//! absent is the response that dropped the ask, a bare flag or a value no
//! reader accepts is the response that kept the parameter without filling it
//! in, and only the port the request left from discharges the duty.
//!
//! **`response-destination` needs no pairing**: the response carries the stamp
//! its sender aims by ([`ResponseDestination`]).

use std::collections::BTreeMap;

use sip_message::sniff::{self, ViaRport};

use crate::verdict::{Decision, Evidence, Finding, RuleId};
use crate::wire::{endpoint_addr, Kind, Msg, WireView};

use super::sides::Sides;
use super::Obligation;

mod destination;

pub(crate) use destination::sender_listens_at;
pub use destination::ResponseDestination;

crate::registry::rules! {
    /// RFC 3581 §4: a server that took a request advertising a bare `;rport` echoes
    /// `rport=<source-port>` on the response's top Via. Charges the server.
    RportEcho = "rport-echo";
    /// RFC 3261 §18.2.2, RFC 3581 §4: a response over unreliable unicast goes to
    /// the address its own top Via names. Charges the sender.
    ResponseDestination = "response-destination";
}

/// **RFC 3581 §4 — a server that takes `rport` echoes `rport=<source-port>`.**
/// When a request's top Via advertises a bare `;rport`, the response's top Via
/// carries `rport=N` with the source port the server observed. Dropping the
/// parameter, echoing it empty, or naming a port the request did not leave
/// from leaves the UAC's NAT binding unnamed and the response unroutable back
/// through it. The source port is the one the request carried at this vantage.
///
/// The occasion is ONE response the UAC took on a transaction (Call-ID,
/// top-Via branch, CSeq method) it had opened with a bare `;rport`. Charges
/// the endpoint that sent the response.
///
/// **Gating by consumer policy for the stack under test only**: a fake stack
/// that omits the echo is surfaced as advisory, a stack under test that omits
/// it fails the run.
pub struct RportEcho;

impl Obligation for RportEcho {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let sides = Sides::of(wire.msgs);
        let mut asked: BTreeMap<AskKey<'_>, (&str, Option<u16>)> = BTreeMap::new();
        let mut out = Vec::new();
        for (mi, msg) in wire.msgs.iter().enumerate() {
            let Some(branch) = msg.via_branch.as_deref().filter(|b| !b.is_empty()) else {
                continue;
            };
            match &msg.kind {
                Kind::Request { method } => {
                    if rport_of(msg) == ViaRport::Requested {
                        let source_port = endpoint_addr(&msg.src).map(|a| a.port());
                        asked
                            .insert(asked_key(&sides, msg, branch), (method.as_str(), source_port));
                    }
                }
                Kind::Response { status } => {
                    let Some((request_method, source_port)) =
                        asked.get(&asked_key(&sides, msg, branch)).copied()
                    else {
                        continue;
                    };
                    let finding = |decision| Finding {
                        rule: RuleId::RportEcho,
                        emitter: msg.src.to_string(),
                        taker: msg.dst.to_string(),
                        cseq: msg.cseq,
                        relayed: false,
                        anchor: mi,
                        decision,
                    };
                    if msg.head.is_none() {
                        out.push(finding(Decision::Undecidable("no header block at this vantage")));
                        continue;
                    }
                    let (echoed_empty, echoed_port) = match (rport_of(msg), source_port) {
                        (ViaRport::Observed(_), None) => {
                            out.push(finding(Decision::Undecidable(
                                "no source address at this vantage",
                            )));
                            continue;
                        }
                        (ViaRport::Observed(port), Some(source)) if port == source => {
                            out.push(finding(Decision::Compliant));
                            continue;
                        }
                        (ViaRport::Observed(port), Some(_)) => (false, Some(port)),
                        (ViaRport::Absent, _) => (false, None),
                        (ViaRport::Requested | ViaRport::Unreadable, _) => (true, None),
                    };
                    out.push(finding(Decision::Violated(Evidence::RportNotEchoed {
                        rport_msg: mi,
                        rport_hop: msg.hop,
                        rport_ts_us: msg.at_us,
                        status: *status,
                        request_method: request_method.to_string(),
                        branch: branch.to_string(),
                        echoed_empty,
                        source_port: echoed_port.and(source_port),
                        echoed_port,
                    })));
                }
            }
        }
        out
    }
}

/// `(UAC socket, Call-ID, top-Via branch, CSeq method)`: one UAC's transaction.
type AskKey<'a> = (&'a str, &'a str, &'a str, String);

/// The transaction `msg` rides, filed under its UAC's sending socket: asks
/// are recorded as the walk goes, so a response is only ever measured against
/// an ask that preceded it.
fn asked_key<'a>(sides: &Sides<'a>, msg: &'a Msg, branch: &'a str) -> AskKey<'a> {
    (sides.uac(msg), msg.call_id.as_str(), branch, msg.cseq_method.to_ascii_uppercase())
}

/// What the message's top Via says about `rport`. A vantage with no header
/// block states nothing, which reads as no ask and no echo.
fn rport_of(msg: &Msg) -> ViaRport {
    msg.head.as_deref().map_or(ViaRport::Absent, sniff::via_rport)
}

#[cfg(test)]
mod tests {
    //! The rule's OWN semantics under a CLOSED observation: which requests open
    //! an occasion, and which of the four parameter states discharges it.

    use std::collections::BTreeMap;

    use crate::verdict::{Decision, Evidence, Finding};
    use crate::wire::{Kind, Msg, Observation, WireView};

    use super::super::Obligation;
    use super::RportEcho;

    const ALICE: &str = "127.0.0.1:5060";
    const BOB: &str = "127.0.0.1:5070";

    /// An OPTIONS alice sent bob, with a caller-chosen top-Via parameter tail.
    fn ask(at_us: u64, branch: &str, via_tail: &str) -> Msg {
        let head = format!(
            "OPTIONS sip:bob@127.0.0.1 SIP/2.0\r\nMax-Forwards: 70\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch={branch}{via_tail}\r\n\
             From: <sip:alice@127.0.0.1>;tag=at\r\n\
             To: <sip:bob@127.0.0.1>;tag=bt\r\n\
             Call-ID: c1\r\n\
             CSeq: 5 OPTIONS\r\n\
             Content-Length: 0\r\n\r\n"
        );
        Msg {
            refused: false,
            at_us,
            src: ALICE.to_string(),
            dst: BOB.to_string(),
            hop: 0,
            repeat: false,
            kind: Kind::Request { method: "OPTIONS".to_string() },
            call_id: "c1".to_string(),
            cseq: 5,
            cseq_method: "OPTIONS".to_string(),
            from_tag: Some("at".to_string()),
            to_tag: Some("bt".to_string()),
            via_branch: Some(branch.to_string()),
            head: Some(head.into_bytes()),
            body: None,
        }
    }

    /// Bob's 200, echoing whatever the caller chose onto the same branch.
    fn answer(at_us: u64, branch: &str, via_tail: &str) -> Msg {
        let head = format!(
            "SIP/2.0 200 OK\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch={branch}{via_tail}\r\n\
             From: <sip:alice@127.0.0.1>;tag=at\r\n\
             To: <sip:bob@127.0.0.1>;tag=bt\r\n\
             Call-ID: c1\r\n\
             CSeq: 5 OPTIONS\r\n\
             Content-Length: 0\r\n\r\n"
        );
        Msg {
            refused: false,
            at_us,
            src: BOB.to_string(),
            dst: ALICE.to_string(),
            hop: 0,
            repeat: false,
            kind: Kind::Response { status: 200 },
            call_id: "c1".to_string(),
            cseq: 5,
            cseq_method: "OPTIONS".to_string(),
            from_tag: Some("at".to_string()),
            to_tag: Some("bt".to_string()),
            via_branch: Some(branch.to_string()),
            head: Some(head.into_bytes()),
            body: None,
        }
    }

    fn obs(msgs: &[Msg]) -> Observation {
        let mut endpoint_last_us: BTreeMap<String, u64> = BTreeMap::new();
        let mut last_us = 0;
        for m in msgs {
            last_us = last_us.max(m.at_us);
            for ep in [&m.src, &m.dst] {
                let at = endpoint_last_us.entry(ep.clone()).or_default();
                *at = (*at).max(m.at_us);
            }
        }
        Observation { last_us, endpoint_last_us, closed: true, own_socket: None }
    }

    fn eval(msgs: &[Msg]) -> Vec<Finding> {
        RportEcho.eval(&WireView { msgs, obs: &obs(msgs) })
    }

    fn hits(msgs: &[Msg]) -> Vec<Finding> {
        eval(msgs).into_iter().filter(Finding::violated).collect()
    }

    /// The echo carrying the observed port is the obligation met, and it is one
    /// occasion charged to the endpoint that answered.
    #[test]
    fn an_echoed_source_port_is_compliant() {
        let msgs = [ask(1_000, "z9hG4bK-o", ";rport"), answer(2_000, "z9hG4bK-o", ";rport=5060")];
        let all = eval(&msgs);
        assert_eq!(all.len(), 1, "one occasion, the response: {all:?}");
        assert!(matches!(all[0].decision, Decision::Compliant), "{:?}", all[0].decision);
        assert_eq!(all[0].emitter, BOB, "the endpoint that answered is charged");
        assert_eq!(all[0].taker, ALICE);
    }

    /// Dropping the parameter the request advertised is the defect §4 names.
    #[test]
    fn a_dropped_rport_is_violated() {
        let msgs = [ask(1_000, "z9hG4bK-o", ";rport"), answer(2_000, "z9hG4bK-o", "")];
        let f = hits(&msgs);
        assert_eq!(f.len(), 1, "{f:?}");
        let Decision::Violated(Evidence::RportNotEchoed {
            status,
            request_method,
            branch,
            echoed_empty,
            ..
        }) = &f[0].decision
        else {
            panic!("{:?}", f[0].decision)
        };
        assert_eq!((*status, request_method.as_str()), (200, "OPTIONS"));
        assert_eq!(branch.as_str(), "z9hG4bK-o");
        assert!(!echoed_empty, "the parameter is gone, not empty");
    }

    /// Naming a port the request did not leave from aims the response at no
    /// binding: the echo is the source port, not any number.
    #[test]
    fn an_echo_of_another_port_is_violated() {
        let msgs = [ask(1_000, "z9hG4bK-o", ";rport"), answer(2_000, "z9hG4bK-o", ";rport=5099")];
        let f = hits(&msgs);
        assert_eq!(f.len(), 1, "{f:?}");
        let Decision::Violated(Evidence::RportNotEchoed {
            echoed_empty,
            echoed_port,
            source_port,
            ..
        }) = &f[0].decision
        else {
            panic!("{:?}", f[0].decision)
        };
        assert!(!echoed_empty);
        assert_eq!((*echoed_port, *source_port), (Some(5099), Some(5060)));
    }

    /// A vantage whose request source is no address cannot say which port the
    /// echo owes.
    #[test]
    fn an_echo_with_no_source_address_is_undecidable() {
        let mut asked = ask(1_000, "z9hG4bK-o", ";rport");
        asked.src = "alice".to_string();
        let mut answered = answer(2_000, "z9hG4bK-o", ";rport=5060");
        answered.dst = "alice".to_string();
        let all = eval(&[asked, answered]);
        assert_eq!(all.len(), 1, "{all:?}");
        assert!(matches!(all[0].decision, Decision::Undecidable(_)), "{:?}", all[0].decision);
    }

    /// Keeping the parameter without filling it in is the other half: a bare
    /// flag and a value no reader accepts both leave the port unnamed.
    #[test]
    fn an_unfilled_rport_is_violated() {
        for tail in [";rport", ";rport=nope"] {
            let msgs = [ask(1_000, "z9hG4bK-o", ";rport"), answer(2_000, "z9hG4bK-o", tail)];
            let f = hits(&msgs);
            assert_eq!(f.len(), 1, "{tail}: {f:?}");
            let Decision::Violated(Evidence::RportNotEchoed { echoed_empty, .. }) = &f[0].decision
            else {
                panic!("{:?}", f[0].decision)
            };
            assert!(echoed_empty, "{tail}");
        }
    }

    /// A request that never asked opens no occasion — §4's duty is conditional
    /// — and neither does a branch this vantage saw no request on.
    #[test]
    fn a_response_to_no_ask_opens_no_occasion() {
        let unasked = [ask(1_000, "z9hG4bK-o", ""), answer(2_000, "z9hG4bK-o", "")];
        assert!(eval(&unasked).is_empty(), "{:?}", eval(&unasked));

        let orphan = [answer(1_000, "z9hG4bK-unseen", "")];
        assert!(eval(&orphan).is_empty());
    }

    /// A UAC that sends from one socket and names another as its sent-by owns
    /// the ask the response at that sent-by answers: the server is judged.
    #[test]
    fn a_two_socket_uac_s_ask_is_judged_at_its_sent_by() {
        let mut asked = ask(1_000, "z9hG4bK-o", ";rport");
        asked.src = "127.0.0.1:40000".to_string();
        let dropped = [asked.clone(), answer(2_000, "z9hG4bK-o", ";rport")];
        let f = hits(&dropped);
        assert_eq!(f.len(), 1, "{:?}", eval(&dropped));
        let Decision::Violated(Evidence::RportNotEchoed { echoed_empty, .. }) = &f[0].decision
        else {
            panic!("{:?}", f[0].decision)
        };
        assert!(echoed_empty);
        assert_eq!(f[0].emitter, BOB);

        let echoed = [asked, answer(2_000, "z9hG4bK-o", ";rport=40000")];
        let all = eval(&echoed);
        assert_eq!(all.len(), 1, "{all:?}");
        assert!(matches!(all[0].decision, Decision::Compliant), "{:?}", all[0].decision);
    }

    /// A response sent to an address its request's sender never wrote reached
    /// no one that asked.
    #[test]
    fn a_response_past_every_address_the_uac_wrote_opens_no_occasion() {
        let mut asked = ask(1_000, "z9hG4bK-o", ";rport");
        asked.src = "127.0.0.1:40000".to_string();
        let mut astray = answer(2_000, "z9hG4bK-o", "");
        astray.dst = "127.0.0.1:5999".to_string();
        assert!(eval(&[asked, astray]).is_empty());
    }

    /// The ask rides one transaction: a CANCEL on the request's branch files
    /// its own ask, and the request's response is judged against the request's.
    #[test]
    fn a_cancel_on_the_branch_keeps_its_own_ask() {
        let mut cancel = ask(1_500, "z9hG4bK-o", ";rport");
        cancel.kind = Kind::Request { method: "CANCEL".to_string() };
        cancel.cseq_method = "CANCEL".to_string();
        let msgs = [ask(1_000, "z9hG4bK-o", ";rport"), cancel, answer(2_000, "z9hG4bK-o", "")];
        let f = hits(&msgs);
        assert_eq!(f.len(), 1, "{f:?}");
        let Decision::Violated(Evidence::RportNotEchoed { request_method, .. }) = &f[0].decision
        else {
            panic!("{:?}", f[0].decision)
        };
        assert_eq!(request_method, "OPTIONS");
    }

    /// The ask is the TAKER's own: a response answering someone else's branch
    /// on the same wire is not this endpoint's occasion.
    #[test]
    fn the_ask_belongs_to_the_endpoint_that_sent_the_request() {
        let mut elsewhere = ask(1_000, "z9hG4bK-o", ";rport");
        elsewhere.src = BOB.to_string();
        elsewhere.dst = ALICE.to_string();
        let msgs = [elsewhere, answer(2_000, "z9hG4bK-o", "")];
        assert!(eval(&msgs).is_empty(), "bob asked, so bob's own response is not judged here");
    }
}
