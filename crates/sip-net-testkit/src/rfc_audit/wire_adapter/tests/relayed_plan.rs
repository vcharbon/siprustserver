//! The relayed-session-plan row over the whole call (RFC 3264 §5-6, RFC 7092
//! §3). A relay bridges a caller to a media resource, then to a callee; the
//! loss model drops the relay's first BYE to the resource, so the view shows
//! the resource's leg live until the BYE's re-send. A divergence the view
//! shows only for that reason is explained by the loss facts; one they do
//! not explain stays.

use super::*;
use crate::types::RecvDisposition::LossModel;

const MRF: &str = "127.0.0.1:5072";
const MRF2: &str = "127.0.0.1:5073";

const OFFER: &str = "v=0\r\n\
o=alice 1 1 IN IP4 127.0.0.1\r\n\
s=-\r\n\
c=IN IP4 127.0.0.1\r\n\
t=0 0\r\n\
m=audio 10000 RTP/AVP 0 8\r\n";

/// An answer from `origin` choosing payload type `pt`.
fn answer(origin: &str, pt: u8) -> String {
    format!(
        "v=0\r\no={origin} 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
         m=audio 20000 RTP/AVP {pt}\r\n"
    )
}

/// One datagram: `first` its start line, its top Via `via` on `branch`, on
/// Call-ID `cid`, From `(user, tag)`, To `(user, tag)`, CSeq `(n, method)`,
/// with `body` as SDP when it is not empty.
#[allow(clippy::too_many_arguments)]
fn sip(
    first: &str,
    (via, branch): (&str, &str),
    cid: &str,
    from: (&str, &str),
    to: (&str, Option<&str>),
    (cseq, method): (u32, &str),
    contact: Option<&str>,
    body: &str,
) -> Vec<u8> {
    let to_tag = to.1.map_or(String::new(), |t| format!(";tag={t}"));
    let contact = contact.map_or(String::new(), |c| format!("Contact: <sip:{c}>\r\n"));
    let ctype = if body.is_empty() { "" } else { "Content-Type: application/sdp\r\n" };
    let max_forwards = if first.starts_with("SIP/") { "" } else { "Max-Forwards: 70\r\n" };
    format!(
        "{first}\r\nVia: SIP/2.0/UDP {via};branch={branch}\r\n{max_forwards}\
         From: <sip:{}@127.0.0.1>;tag={}\r\nTo: <sip:{}@127.0.0.1>{to_tag}\r\n\
         Call-ID: {cid}\r\nCSeq: {cseq} {method}\r\n{contact}{ctype}\
         Content-Length: {}\r\n\r\n{body}",
        from.0,
        from.1,
        to.0,
        body.len(),
    )
    .into_bytes()
}

/// The relay's leg to `peer`, `user` at its tag `tag` on Call-ID `cid`: its
/// INVITE offering both codecs, the 2xx, the relay's ACK and BYE.
struct Leg<'a> {
    peer: &'a str,
    user: &'a str,
    cid: &'a str,
    tag: &'a str,
}

impl Leg<'_> {
    fn invite(&self) -> Vec<u8> {
        let first = format!("INVITE sip:{}@{} SIP/2.0", self.user, self.peer);
        let (from, to) = (("relay", "r"), (self.user, None));
        sip(&first, (SUT, "z9hG4bK-i"), self.cid, from, to, (1, "INVITE"), Some(SUT), OFFER)
    }

    fn ok(&self, pt: u8) -> Vec<u8> {
        let to = (self.user, Some(self.tag));
        let body = answer(self.user, pt);
        let contact = Some(self.peer);
        sip(
            "SIP/2.0 200 OK",
            (SUT, "z9hG4bK-i"),
            self.cid,
            ("relay", "r"),
            to,
            (1, "INVITE"),
            contact,
            &body,
        )
    }

    fn request(&self, method: &str, cseq: u32, branch: &str) -> Vec<u8> {
        let first = format!("{method} sip:{}@{} SIP/2.0", self.user, self.peer);
        let to = (self.user, Some(self.tag));
        sip(&first, (SUT, branch), self.cid, ("relay", "r"), to, (cseq, method), None, "")
    }

    fn bye_ok(&self) -> Vec<u8> {
        let to = (self.user, Some(self.tag));
        sip(
            "SIP/2.0 200 OK",
            (SUT, "z9hG4bK-b"),
            self.cid,
            ("relay", "r"),
            to,
            (2, "BYE"),
            None,
            "",
        )
    }
}

const MEDIA: Leg = Leg { peer: MRF, user: "mrf", cid: "cid-m@127.0.0.1", tag: "mt" };
const MEDIA2: Leg = Leg { peer: MRF2, user: "mrf2", cid: "cid-m2@127.0.0.1", tag: "m2t" };
const CALLEE: Leg = Leg { peer: BOB, user: "bob", cid: "cid-b@127.0.0.1", tag: "bt" };
const CALLER_CID: &str = "cid-a@127.0.0.1";

/// The caller's INVITE and ACK and the relay's 2xx and BYE on her leg.
fn caller(
    first: &str,
    cseq: (u32, &str),
    from: (&str, &str),
    to: (&str, Option<&str>),
    body: &str,
) -> Vec<u8> {
    let via = if from.0 == "alice" { (ALICE, "z9hG4bK-a") } else { (SUT, "z9hG4bK-ab") };
    let via = if cseq.1 == "ACK" { (ALICE, "z9hG4bK-aa") } else { via };
    let contact = (cseq.1 == "INVITE").then_some(if from.0 == "alice" { ALICE } else { SUT });
    sip(first, via, CALLER_CID, from, to, cseq, contact, body)
}

/// The call's events: the relay's BYE to the media resource lost on arrival
/// at `lost_at` (none when `None`), bob's BYE at 20, the BYE's re-send
/// delivered at 530 and the relay's BYE to alice at 600, both past T1 after
/// bob's: a relay giving either leg up within T1 of bob's BYE makes that rest
/// no occasion.
fn bridged(lost_at: Option<u64>) -> Vec<Stamped<SignalingNetworkEvent>> {
    let alice = ("alice", "at");
    let relay_to_alice = ("relay", "rt");
    let mut evs = vec![
        sent(
            ALICE,
            caller(
                "INVITE sip:relay@127.0.0.1:5080 SIP/2.0",
                (1, "INVITE"),
                alice,
                ("relay", None),
                OFFER,
            ),
            SUT,
            1,
        ),
        recv(MRF, MEDIA.invite(), SUT, 2),
        sent(MRF, MEDIA.ok(8), SUT, 3),
        recv(MRF, MEDIA.request("ACK", 1, "z9hG4bK-ma"), SUT, 4),
        recv(BOB, CALLEE.invite(), SUT, 10),
        sent(BOB, CALLEE.ok(0), SUT, 11),
        recv(BOB, CALLEE.request("ACK", 1, "z9hG4bK-ba"), SUT, 12),
        recv(
            ALICE,
            caller(
                "SIP/2.0 200 OK",
                (1, "INVITE"),
                alice,
                ("relay", Some("rt")),
                &answer("relay", 0),
            ),
            SUT,
            13,
        ),
        sent(
            ALICE,
            caller(
                "ACK sip:relay@127.0.0.1:5080 SIP/2.0",
                (1, "ACK"),
                alice,
                ("relay", Some("rt")),
                "",
            ),
            SUT,
            14,
        ),
        sent(
            BOB,
            sip(
                "BYE sip:relay@127.0.0.1:5080 SIP/2.0",
                (BOB, "z9hG4bK-bb"),
                CALLEE.cid,
                ("bob", "bt"),
                ("relay", Some("r")),
                (1, "BYE"),
                None,
                "",
            ),
            SUT,
            20,
        ),
        recv(
            BOB,
            sip(
                "SIP/2.0 200 OK",
                (BOB, "z9hG4bK-bb"),
                CALLEE.cid,
                ("bob", "bt"),
                ("relay", Some("r")),
                (1, "BYE"),
                None,
                "",
            ),
            SUT,
            21,
        ),
        recv(MRF, MEDIA.request("BYE", 2, "z9hG4bK-b"), SUT, 530),
        sent(MRF, MEDIA.bye_ok(), SUT, 531),
        recv(
            ALICE,
            caller(
                "BYE sip:alice@127.0.0.1:5060 SIP/2.0",
                (2, "BYE"),
                relay_to_alice,
                ("alice", Some("at")),
                "",
            ),
            SUT,
            600,
        ),
        sent(
            ALICE,
            caller("SIP/2.0 200 OK", (2, "BYE"), relay_to_alice, ("alice", Some("at")), ""),
            SUT,
            601,
        ),
    ];
    if let Some(at) = lost_at {
        evs.push(arrival(MRF, MEDIA.request("BYE", 2, "z9hG4bK-b"), SUT, at, LossModel, None));
        evs.sort_by_key(|e| e.seq);
    }
    evs
}

fn diverged(evs: &[Stamped<SignalingNetworkEvent>]) -> Vec<RfcFinding> {
    let rule = RuleId::RelayedSessionPlanAgrees.token();
    evaluate_rfc_findings(evs).into_iter().filter(|f| f.rule == rule).collect()
}

/// The relay's BYE to the resource lost before bob hangs up: at bob's BYE the
/// view shows the resource's leg alone live, its PCMA against the caller's
/// PCMU, and the loss facts explain it.
#[test]
fn a_divergence_over_the_relays_lost_bye_to_the_other_leg_is_explained() {
    assert_eq!(diverged(&bridged(Some(5))), Vec::new());
}

/// The same wire with no loss recorded: nothing explains the divergence.
#[test]
fn the_same_divergence_with_no_loss_recorded_is_flagged() {
    let found = diverged(&bridged(None));
    assert_eq!(found.len(), 1, "{found:?}");
}

/// The relay's BYE to the resource lost only after bob hung up: when the plans
/// were compared, the resource's leg was live, so the loss explains nothing.
#[test]
fn a_bye_lost_after_the_plans_were_compared_explains_nothing() {
    let found = diverged(&bridged(Some(25)));
    assert_eq!(found.len(), 1, "{found:?}");
}

/// The relay answers alice from a media resource (PCMA), releases it, then
/// calls bob, who answers PCMU at 11; a second resource confirms at 19, and
/// alice hangs up at 600. With `lost`, bob's 200 is lost on its way and his
/// re-send reaches the relay at `taken_at`, which ACKs it.
fn answered_unseen(lost: bool, taken_at: u64) -> Vec<Stamped<SignalingNetworkEvent>> {
    let alice = ("alice", "at");
    let mut evs = vec![
        sent(
            ALICE,
            caller(
                "INVITE sip:relay@127.0.0.1:5080 SIP/2.0",
                (1, "INVITE"),
                alice,
                ("relay", None),
                OFFER,
            ),
            SUT,
            1,
        ),
        recv(MRF, MEDIA.invite(), SUT, 2),
        sent(MRF, MEDIA.ok(8), SUT, 3),
        recv(MRF, MEDIA.request("ACK", 1, "z9hG4bK-ma"), SUT, 4),
        recv(
            ALICE,
            caller(
                "SIP/2.0 200 OK",
                (1, "INVITE"),
                alice,
                ("relay", Some("rt")),
                &answer("relay", 8),
            ),
            SUT,
            5,
        ),
        sent(
            ALICE,
            caller(
                "ACK sip:relay@127.0.0.1:5080 SIP/2.0",
                (1, "ACK"),
                alice,
                ("relay", Some("rt")),
                "",
            ),
            SUT,
            6,
        ),
        recv(MRF, MEDIA.request("BYE", 2, "z9hG4bK-b"), SUT, 7),
        sent(MRF, MEDIA.bye_ok(), SUT, 8),
        recv(BOB, CALLEE.invite(), SUT, 10),
        sent(BOB, CALLEE.ok(0), SUT, 11),
        recv(MRF2, MEDIA2.invite(), SUT, 17),
        sent(MRF2, MEDIA2.ok(0), SUT, 18),
        recv(MRF2, MEDIA2.request("ACK", 1, "z9hG4bK-m2a"), SUT, 19),
        recv(BOB, CALLEE.request("ACK", 1, "z9hG4bK-ba"), SUT, taken_at + 1),
        sent(
            ALICE,
            caller(
                "BYE sip:relay@127.0.0.1:5080 SIP/2.0",
                (2, "BYE"),
                alice,
                ("relay", Some("rt")),
                "",
            ),
            SUT,
            600,
        ),
        recv(
            ALICE,
            caller("SIP/2.0 200 OK", (2, "BYE"), alice, ("relay", Some("rt")), ""),
            SUT,
            601,
        ),
        recv(BOB, CALLEE.request("BYE", 2, "z9hG4bK-b"), SUT, 602),
        sent(BOB, CALLEE.bye_ok(), SUT, 603),
        recv(MRF2, MEDIA2.request("BYE", 2, "z9hG4bK-b"), SUT, 604),
        sent(MRF2, MEDIA2.bye_ok(), SUT, 605),
    ];
    if lost {
        evs.push(lost_send(BOB, CALLEE.ok(0), SUT, 11));
        evs.push(re_emit(BOB, CALLEE.ok(0), SUT, taken_at));
    }
    evs.sort_by_key(|e| e.seq);
    evs
}

/// RFC 3261 §13.3.1.4: bob's 200 lost on its way, the relay takes his re-send
/// only after the second resource confirmed; the rest the view shows between
/// his 200 and that confirmation is no rest of the relay's, and the loss facts
/// explain the divergence.
#[test]
fn a_divergence_over_the_other_legs_lost_answer_is_explained() {
    assert_eq!(diverged(&answered_unseen(true, 511)), Vec::new());
}

/// The same wire with bob's 200 delivered: the relay held a PCMU leg beside
/// alice's PCMA, and the divergence is flagged.
#[test]
fn the_same_divergence_with_the_answer_delivered_is_flagged() {
    let found = diverged(&answered_unseen(false, 12));
    assert_eq!(found.len(), 1, "{found:?}");
}

/// bob's re-send reaches the relay before the second resource confirms: the
/// relay held bob's answer in that rest, and the loss explains nothing.
#[test]
fn an_answer_taken_again_inside_the_rest_explains_nothing() {
    let found = diverged(&answered_unseen(true, 14));
    assert_eq!(found.len(), 1, "{found:?}");
}
