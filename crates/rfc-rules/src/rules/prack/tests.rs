//! The family's OWN semantics: what an adapter's event fixtures cannot
//! state — the closed-observation ruling, the fork partition, and
//! each rule's undecidable gates.

use std::collections::BTreeMap;

use crate::verdict::{Decision, Evidence, RuleId};
use crate::wire::{Kind, Msg, Observation, WireView};

use super::super::Obligation;
use super::{
    Delay2xxOnUnackedReliable1xxWithSdp, NoNewReliable1xxAfterFinal,
    NoOverlappingReliableProvisionals, NoPrackOf100Trying, NoPrackOfOutOfOrderRseq,
    NoReliable1xxOnNonInvite, NonContiguousRseq, Prack2xxOr481, PrackAfterInviteFailure,
    PrackAnswers1xxOffer, RackWithoutKnownInvite, ReliableNeedsClientOptIn,
    RequireReliable1xxOnRequire, UnackedReliableProvisional, UnmatchedPrackProxied,
};

mod acknowledgement;
mod agent;
mod answering;
mod calls;
mod failure;
mod negotiation;
mod offer;
mod opener;
mod sequence;

const UAC: &str = "10.0.0.1:5060";
const UAS: &str = "10.0.0.2:5060";
/// The UAS's Contact where it is not the address the INVITE was sent to
/// (RFC 3261 §12.1.1): the remote target of every request on the dialog.
const UAS_CONTACT: &str = "10.0.0.3:5060";
/// A proxy on the INVITE's path that did not record-route.
const PROXY: &str = "10.0.0.4:5060";

fn msg(
    at_us: u64,
    src: &str,
    dst: &str,
    kind: Kind,
    cseq: u32,
    to_tag: Option<&str>,
    head: String,
) -> Msg {
    let body = fixture_body(&head);
    Msg {
        refused: false,
        at_us,
        src: src.to_string(),
        dst: dst.to_string(),
        hop: 0,
        repeat: false,
        kind,
        call_id: "c1".to_string(),
        cseq,
        cseq_method: "INVITE".to_string(),
        via_branch: None,
        from_tag: Some("fa".to_string()),
        to_tag: to_tag.map(str::to_string),
        head: Some(head.into_bytes()),
        body: Some(body),
    }
}

/// The body a fixture's `head` declares: the description [`SDP`] under
/// `application/sdp`, none otherwise.
fn fixture_body(head: &str) -> Vec<u8> {
    match head.contains("Content-Type: application/sdp") {
        true => SDP.as_bytes().to_vec(),
        false => Vec::new(),
    }
}

/// `m`, whose head declares the description [`SDP`], carrying in its place a
/// multipart body whose one part is no session description (RFC 5621 §3.1):
/// a body rides, no offer or answer does.
fn framing_no_description(mut m: Msg) -> Msg {
    let part = "--b1\r\nContent-Type: application/vnd.example\r\n\r\npayload\r\n--b1--\r\n";
    let framed =
        format!("Content-Type: multipart/mixed;boundary=b1\r\nContent-Length: {}\r\n", part.len());
    let head = String::from_utf8(m.head.take().unwrap_or_default()).unwrap_or_default();
    m.head = Some(head.replace(&body_rows(true), &framed).into_bytes());
    m.body = Some(part.as_bytes().to_vec());
    m
}

/// `m`, an INVITE or a response to it, moved onto the INVITE transaction
/// numbered `cseq`: a re-INVITE's.
fn on_invite_cseq(mut m: Msg, cseq: u32) -> Msg {
    let head = String::from_utf8(m.head.take().unwrap_or_default()).unwrap_or_default();
    m.head = Some(head.replace("CSeq: 1 INVITE", &format!("CSeq: {cseq} INVITE")).into_bytes());
    m.cseq = cseq;
    m
}

/// `m` as a vantage that recorded no body bytes sees it.
fn unrecorded_body(mut m: Msg) -> Msg {
    m.body = None;
    m
}

/// An INVITE offering `100rel`, from `src`.
fn invite(at_us: u64, src: &str, dst: &str, cseq: u32) -> Msg {
    let head = format!(
        "INVITE sip:bob@h SIP/2.0\r\nMax-Forwards: 70\r\nContact: <sip:fixture@192.0.2.99>\r\nFrom: <sip:a@h>;tag=fa\r\nTo: <sip:b@h>\r\n\
             CSeq: {cseq} INVITE\r\nSupported: 100rel\r\nContent-Length: 0\r\n\r\n"
    );
    msg(at_us, src, dst, Kind::Request { method: "INVITE".to_string() }, cseq, None, head)
}

/// A reliable provisional the UAS sends on early dialog `to_tag`.
fn reliable(
    at_us: u64,
    src: &str,
    dst: &str,
    status: u16,
    cseq: u32,
    rseq: u64,
    to_tag: &str,
) -> Msg {
    let head = format!(
        "SIP/2.0 {status} Ringing\r\nContact: <sip:fixture@192.0.2.98>\r\nFrom: <sip:a@h>;tag=fa\r\nTo: <sip:b@h>;tag={to_tag}\r\n\
             CSeq: {cseq} INVITE\r\nRequire: 100rel\r\nRSeq: {rseq}\r\nContent-Length: 0\r\n\r\n"
    );
    msg(at_us, src, dst, Kind::Response { status }, cseq, Some(to_tag), head)
}

/// A PRACK whose `RAck` names `(rseq, rack_cseq)`.
fn prack(
    at_us: u64,
    src: &str,
    dst: &str,
    cseq: u32,
    rseq: u64,
    rack_cseq: u32,
    to_tag: &str,
) -> Msg {
    let head = format!(
        "PRACK sip:bob@h SIP/2.0\r\nMax-Forwards: 70\r\nFrom: <sip:a@h>;tag=fa\r\nTo: <sip:b@h>;tag={to_tag}\r\n\
             CSeq: {cseq} PRACK\r\nRAck: {rseq} {rack_cseq} INVITE\r\nContent-Length: 0\r\n\r\n"
    );
    let mut m = msg(
        at_us,
        src,
        dst,
        Kind::Request { method: "PRACK".to_string() },
        cseq,
        Some(to_tag),
        head,
    );
    m.cseq_method = "PRACK".to_string();
    m
}

/// The INVITE final that releases the transaction.
fn ok200(at_us: u64, cseq: u32, to_tag: &str) -> Msg {
    let head = format!(
        "SIP/2.0 200 OK\r\nContact: <sip:fixture@192.0.2.98>\r\nFrom: <sip:a@h>;tag=fa\r\nTo: <sip:b@h>;tag={to_tag}\r\n\
             CSeq: {cseq} INVITE\r\nContent-Length: 0\r\n\r\n"
    );
    msg(at_us, UAS, UAC, Kind::Response { status: 200 }, cseq, Some(to_tag), head)
}

fn obs(msgs: &[Msg], closed: bool) -> Observation {
    let mut endpoint_last_us: BTreeMap<String, u64> = BTreeMap::new();
    let mut last_us = 0;
    for m in msgs {
        last_us = last_us.max(m.at_us);
        for ep in [&m.src, &m.dst] {
            let at = endpoint_last_us.entry(ep.clone()).or_default();
            *at = (*at).max(m.at_us);
        }
    }
    Observation { last_us, endpoint_last_us, closed, own_socket: None }
}

// ── the §3 negotiation half ─────────────────────────────────────────────
//
// These rules pair a request an endpoint TOOK on a top-Via branch with the
// responses it SENT there, so their fixtures carry a branch (the ones above
// deliberately do not — the obligation half never keys on one).

const INV_BRANCH: &str = "z9hG4bK-i";
const PRACK_BRANCH: &str = "z9hG4bK-p";
const UPDATE_BRANCH: &str = "z9hG4bK-u";
const SDP: &str = "v=0\r\no=- 1 1 IN IP4 h\r\ns=-\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n";

/// The body rows a message carries, as a rule reads them off the head.
fn body_rows(body: bool) -> String {
    match body {
        true => format!("Content-Type: application/sdp\r\nContent-Length: {}\r\n", SDP.len()),
        false => "Content-Length: 0\r\n".to_string(),
    }
}

/// The reliable-provisional markers §3 requires of BOTH halves.
fn reliable_rows(rseq: u64) -> String {
    format!("Require: 100rel\r\nRSeq: {rseq}\r\n")
}

/// An INVITE the UAS takes, with caller-chosen option-tag rows, To tag and
/// body.
fn invite_on(at_us: u64, extra: &str, to_tag: Option<&str>, body: bool) -> Msg {
    let to = match to_tag {
        Some(t) => format!("<sip:b@h>;tag={t}"),
        None => "<sip:b@h>".to_string(),
    };
    let head = format!(
        "INVITE sip:b@h SIP/2.0\r\nMax-Forwards: 70\r\nContact: <sip:fixture@192.0.2.99>\r\nVia: SIP/2.0/UDP h;branch={INV_BRANCH}\r\n\
             From: <sip:a@h>;tag=fa\r\nTo: {to}\r\nCSeq: 1 INVITE\r\n{extra}{}\r\n",
        body_rows(body)
    );
    let mut m =
        msg(at_us, UAC, UAS, Kind::Request { method: "INVITE".to_string() }, 1, to_tag, head);
    m.via_branch = Some(INV_BRANCH.to_string());
    m
}

/// An INVITE-transaction response the UAS sends.
fn inv_resp(at_us: u64, status: u16, extra: &str, body: bool) -> Msg {
    let head = format!(
        "SIP/2.0 {status} X\r\nContact: <sip:fixture@192.0.2.98>\r\nVia: SIP/2.0/UDP h;branch={INV_BRANCH}\r\n\
             From: <sip:a@h>;tag=fa\r\nTo: <sip:b@h>;tag=tb\r\nCSeq: 1 INVITE\r\n{extra}{}\r\n",
        body_rows(body)
    );
    let mut m = msg(at_us, UAS, UAC, Kind::Response { status }, 1, Some("tb"), head);
    m.via_branch = Some(INV_BRANCH.to_string());
    m
}

/// A PRACK the UAC sends, its `RAck` spelled out.
fn prack_on(at_us: u64, rack: &str, body: bool) -> Msg {
    let head = format!(
        "PRACK sip:b@h SIP/2.0\r\nMax-Forwards: 70\r\nVia: SIP/2.0/UDP h;branch={PRACK_BRANCH}\r\n\
             From: <sip:a@h>;tag=fa\r\nTo: <sip:b@h>;tag=tb\r\nCSeq: 2 PRACK\r\n\
             RAck: {rack}\r\n{}\r\n",
        body_rows(body)
    );
    let mut m =
        msg(at_us, UAC, UAS, Kind::Request { method: "PRACK".to_string() }, 2, Some("tb"), head);
    m.cseq_method = "PRACK".to_string();
    m.via_branch = Some(PRACK_BRANCH.to_string());
    m
}

/// The UAS's response on that PRACK's own server transaction.
fn prack_answer(at_us: u64, status: u16) -> Msg {
    let head = format!(
        "SIP/2.0 {status} X\r\nVia: SIP/2.0/UDP h;branch={PRACK_BRANCH}\r\n\
             From: <sip:a@h>;tag=fa\r\nTo: <sip:b@h>;tag=tb\r\nCSeq: 2 PRACK\r\n\
             Content-Length: 0\r\n\r\n"
    );
    let mut m = msg(at_us, UAS, UAC, Kind::Response { status }, 2, Some("tb"), head);
    m.cseq_method = "PRACK".to_string();
    m.via_branch = Some(PRACK_BRANCH.to_string());
    m
}

/// The UAC's CANCEL of its INVITE.
fn cancel(at_us: u64, cseq: u32) -> Msg {
    let head = format!(
        "CANCEL sip:bob@h SIP/2.0\r\nMax-Forwards: 70\r\nFrom: <sip:a@h>;tag=fa\r\nTo: <sip:b@h>\r\n\
             CSeq: {cseq} CANCEL\r\nContent-Length: 0\r\n\r\n"
    );
    let mut m =
        msg(at_us, UAC, UAS, Kind::Request { method: "CANCEL".to_string() }, cseq, None, head);
    m.cseq_method = "CANCEL".to_string();
    m
}

fn decide(rule: &dyn Obligation, msgs: &[Msg]) -> Vec<crate::verdict::Finding> {
    rule.eval(&WireView { msgs, obs: &obs(msgs, true) })
}

/// A reliable provisional on a chosen early dialog — what a fork looks like
/// on the branch it shares with its sibling.
fn fork_resp(at_us: u64, status: u16, extra: &str, to_tag: &str, sdp: bool) -> Msg {
    let head = format!(
        "SIP/2.0 {status} X\r\nContact: <sip:fixture@192.0.2.98>\r\nVia: SIP/2.0/UDP h;branch={INV_BRANCH}\r\n\
             From: <sip:a@h>;tag=fa\r\nTo: <sip:b@h>;tag={to_tag}\r\nCSeq: 1 INVITE\r\n\
             {extra}{}\r\n",
        body_rows(sdp)
    );
    let mut m = msg(at_us, UAS, UAC, Kind::Response { status }, 1, Some(to_tag), head);
    m.via_branch = Some(INV_BRANCH.to_string());
    m
}

/// The PRACK of one fork's provisional, on that fork's own dialog.
fn fork_prack(at_us: u64, rack: &str, to_tag: &str, branch: &str) -> Msg {
    let head = format!(
        "PRACK sip:b@h SIP/2.0\r\nMax-Forwards: 70\r\nVia: SIP/2.0/UDP h;branch={branch}\r\n\
             From: <sip:a@h>;tag=fa\r\nTo: <sip:b@h>;tag={to_tag}\r\nCSeq: 2 PRACK\r\n\
             RAck: {rack}\r\nContent-Length: 0\r\n\r\n"
    );
    let mut m =
        msg(at_us, UAC, UAS, Kind::Request { method: "PRACK".to_string() }, 2, Some(to_tag), head);
    m.cseq_method = "PRACK".to_string();
    m.via_branch = Some(branch.to_string());
    m
}

/// `m` on transaction `branch`, its top Via naming `sent_by`: the socket its
/// sender listens at for the answers (RFC 3261 §18.2.2).
fn via(mut m: Msg, branch: &str, sent_by: &str) -> Msg {
    let head = String::from_utf8(m.head.take().unwrap_or_default()).unwrap_or_default();
    let (start, rest) = head.split_once("\r\n").unwrap_or((head.as_str(), ""));
    m.head = Some(
        format!("{start}\r\nVia: SIP/2.0/UDP {sent_by};branch={branch}\r\n{rest}").into_bytes(),
    );
    m.via_branch = Some(branch.to_string());
    m
}

/// The same message exchanged with the UAS's Contact instead of the address
/// the INVITE reached it on: a request addressed to it, a response sent from
/// it.
fn via_contact(mut m: Msg) -> Msg {
    if m.dst == UAS {
        m.dst = UAS_CONTACT.to_string();
    } else if m.src == UAS {
        m.src = UAS_CONTACT.to_string();
    }
    m
}

/// The UAS's response as it crosses a proxy on the INVITE's path: the hop to
/// the proxy, then the proxy's copy to the UAC.
fn through_proxy(m: Msg) -> [Msg; 2] {
    let mut to_proxy = m.clone();
    to_proxy.dst = PROXY.to_string();
    let mut relayed = m;
    relayed.src = PROXY.to_string();
    relayed.at_us += 10_000;
    [to_proxy, relayed]
}
