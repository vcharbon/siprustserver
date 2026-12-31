use sip_message::{SipMessage, SipParser};

use super::*;

pub(super) fn stack(leg: &str, nonce: &str) -> LegStack {
    let addr: SocketAddr = "127.0.0.1:5060".parse().unwrap();
    LegStack::new(leg, addr, addr, nonce, "", "")
}

/// A leg's dialog carries the identity [`dialog_identity`] names for its
/// leg and nonce: what a lane computes before the run.
#[test]
fn a_leg_dials_under_the_identity_its_leg_and_nonce_name() {
    let identity = dialog_identity("A", "n1");
    assert_eq!(identity.call_id, "A-n1@pivot.invalid");
    assert_eq!(identity.local_tag, "A-n1-tag");
    let leg = stack("A", "n1");
    assert_eq!(leg.call_id(), identity.call_id);
    assert_eq!(leg.dialog.local_tag, identity.local_tag);
}

/// A UAS stack that has taken an inbound INVITE, and the INVITE itself.
pub(super) fn ringing(leg: &str) -> (LegStack, SipRequest) {
    let mut caller = stack("A", "r1a2b3");
    let addresses = Addresses {
        ruri: "sip:callee@pivot.invalid",
        from: "<sip:caller@pivot.invalid>",
        to: "<sip:callee@pivot.invalid>",
    };
    let invite = caller
        .out_of_dialog(Method::Invite, &addresses, &[], Vec::new(), None, None)
        .expect("the caller composes its INVITE");
    let mut uas = stack(leg, "r1a2b3");
    uas.learn_request(&invite);
    (uas, invite)
}

pub(super) fn reliable(rseq: &str) -> Vec<TemplateHeader> {
    vec![TemplateHeader::frozen("Require", "100rel"), TemplateHeader::frozen("RSeq", rseq)]
}

/// A caller stack that has put its INVITE on the wire.
pub(super) fn calling() -> LegStack {
    calling_with_cseq(None)
}

pub(super) fn calling_with_cseq(cseq: Option<u32>) -> LegStack {
    let mut uac = stack("A", "r1a2b3");
    let addresses = Addresses {
        ruri: "sip:callee@pivot.invalid",
        from: "<sip:caller@pivot.invalid>",
        to: "<sip:callee@pivot.invalid>",
    };
    uac.out_of_dialog(Method::Invite, &addresses, &[], Vec::new(), None, cseq)
        .expect("the caller composes its INVITE");
    uac
}

pub(super) fn to_tag(response: &SipResponse) -> String {
    response.to().tag().expect("a response under a dialog carries a To-tag").to_string()
}

pub(super) fn header(request: &SipRequest, name: sip_message::HeaderName) -> String {
    request.raw_text(name).next().map(|s| s.to_string()).unwrap_or_default()
}

/// RFC 3261 §18.2.2: what came on a connection is answered on it, so a Via naming a host
/// stands in no answer's way; over UDP it names no address to answer at.
#[test]
fn a_via_naming_a_host_leaves_a_target_to_what_came_on_a_connection_alone() {
    let (_, invite) = ringing("B");
    let wire = String::from_utf8(sip_message::serialize(&SipMessage::Request(invite)));
    let wire = wire.expect("text").replace("127.0.0.1:5060;branch", "node.example:5060;branch");
    let answered_at = |transport: Transport| {
        let wire = wire.replace("SIP/2.0/UDP", &format!("SIP/2.0/{}", transport.in_via()));
        let parsed = sip_message::CustomParser::built().parse(wire.as_bytes());
        let Ok(SipMessage::Request(invite)) = parsed else { panic!("an INVITE") };
        assert_eq!(invite.top_via().host_port().0, "node.example");
        let mut uas = stack("B", "r1a2b3").over(transport);
        uas.learn_request(&invite);
        uas.response_target(Some("INVITE"))
    };
    let route_target = stack("B", "r1a2b3").next_hop();
    assert_eq!(answered_at(Transport::Tls), Some(route_target));
    assert_eq!(answered_at(Transport::Tcp), Some(route_target));
    assert_eq!(answered_at(Transport::Udp), None);
}

/// RFC 3261 §12.1.2: a provisional carrying a new Contact refreshes the
/// early dialog's remote target. After `refresh_target` the leg's Contact
/// names a user part of its own, on that message and every later one.
#[test]
fn a_target_refresh_changes_the_contact_the_leg_states() {
    let (mut uas, _) = ringing("B");
    let ring = |uas: &mut LegStack| {
        let answer =
            Answer { status: 180, reason: "Ringing", cseq_method: Some("INVITE"), early_tag: None };
        let r = uas.respond(&answer, &[], Vec::new(), None).expect("a ring");
        r.contacts().as_slice().first().expect("a 180 states a Contact").uri().to_string()
    };
    let first = ring(&mut uas);
    uas.refresh_target(1);
    let second = ring(&mut uas);
    assert_ne!(first, second, "the refreshed target is another URI");
    assert!(second.contains("B-1@"), "{second}");
    assert_eq!(ring(&mut uas), second, "the refresh holds for later messages");
}

/// RFC 3261 §8.1.1.8, §20.10: the Contact's display name and user part are
/// the party's choice. A stated Contact rides the INVITE that states it and
/// every later message of the leg, its host and port the bound socket's; a
/// target refresh numbers the stated user part.
#[test]
fn a_stated_contact_names_its_display_and_user_on_every_later_message() {
    let mut uac = stack("A", "r1a2b3");
    uac.state_contact(Some("Front Desk"), Some("+15556000777"));
    let addresses = Addresses {
        ruri: "sip:callee@pivot.invalid",
        from: "<sip:caller@pivot.invalid>",
        to: "<sip:callee@pivot.invalid>",
    };
    let invite = uac
        .out_of_dialog(Method::Invite, &addresses, &[], Vec::new(), None, None)
        .expect("the caller composes its INVITE");
    assert_eq!(
        header(&invite, sip_message::HeaderName::Contact),
        "\"Front Desk\" <sip:+15556000777@127.0.0.1:5060>"
    );
    uac.state_contact(None, Some("+15556000778"));
    uac.refresh_target(1);
    let again = uac
        .out_of_dialog(Method::Options, &addresses, &[], Vec::new(), None, None)
        .expect("an OPTIONS");
    assert_eq!(
        header(&again, sip_message::HeaderName::Contact),
        "\"Front Desk\" <sip:+15556000778-1@127.0.0.1:5060>"
    );
}

/// RFC 3261 §25.1: a SIP URI's userinfo is optional. A stated empty user
/// part states a Contact with none, `<sip:host:port>`; a later target refresh
/// still names a URI of its own, the leg id numbered.
#[test]
fn a_stated_empty_contact_user_states_no_userinfo() {
    let addr: SocketAddr = "127.0.0.1:5070".parse().unwrap();
    let mut uac = LegStack::new("A", addr, addr, "r1a2b3", "", "");
    uac.state_contact(None, Some(""));
    let addresses = Addresses {
        ruri: "sip:callee@pivot.invalid",
        from: "<sip:caller@pivot.invalid>",
        to: "<sip:callee@pivot.invalid>",
    };
    let invite = uac
        .out_of_dialog(Method::Invite, &addresses, &[], Vec::new(), None, None)
        .expect("the caller composes its INVITE");
    assert_eq!(header(&invite, sip_message::HeaderName::Contact), "<sip:127.0.0.1:5070>");
    uac.refresh_target(2);
    let again = uac
        .out_of_dialog(Method::Options, &addresses, &[], Vec::new(), None, None)
        .expect("an OPTIONS");
    assert_eq!(header(&again, sip_message::HeaderName::Contact), "<sip:A-2@127.0.0.1:5070>");
}

// ── UPDATE on an early dialog (RFC 3311 §5.1) ───────────────────────────

/// Compile once, run MANY: two instances of one plan must not share a
/// dialog identity, or the second run folds into the first's state.
#[test]
fn two_runs_of_one_leg_mint_disjoint_identities() {
    let first = stack("A", "r1a2b3");
    let second = stack("A", "r9z8y7");
    assert_ne!(first.call_id(), second.call_id());
    assert_ne!(first.local_tag(), second.local_tag());
    // The leg id stays in front, so a trace still reads.
    assert!(first.call_id().starts_with("A-"), "{}", first.call_id());
    assert!(first.local_tag().starts_with("A-"), "{}", first.local_tag());
}

#[test]
fn two_legs_of_one_run_mint_disjoint_identities() {
    let a = stack("A", "r1a2b3");
    let b = stack("B", "r1a2b3");
    assert_ne!(a.call_id(), b.call_id());
    assert_ne!(a.local_tag(), b.local_tag());
}

/// §8.1.1.7: a branch is unique across TIME, not merely within a run.
/// §17.2.3 matches a server transaction on branch + sent-by + method and
/// never on the Call-ID, so two runs on one socket would otherwise merge.
#[test]
fn two_runs_mint_disjoint_via_branches() {
    let mut first = stack("A", "r1a2b3");
    let mut second = stack("A", "r9z8y7");
    let branches = |s: &mut LegStack| {
        (0..3).map(|_| s.via().branch().unwrap_or_default().to_string()).collect::<Vec<_>>()
    };
    let one = branches(&mut first);
    let two = branches(&mut second);
    assert!(one.iter().all(|b| b.starts_with("z9hG4bK")), "{one:?}");
    for branch in &one {
        assert!(!two.contains(branch), "{branch} minted by both runs");
    }
    // And each run's own branches stay distinct per transaction.
    let mut sorted = one.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), one.len(), "{one:?}");
}

/// RFC 3261 §8.1.1.6, §20.22: a dialog-opening request states its own hop
/// count where the document states one; the line rides once, and a stated
/// value that is no 0–255 count refuses the request.
#[test]
fn a_stated_max_forwards_replaces_the_default_hop_count() {
    let addresses = Addresses {
        ruri: "sip:callee@pivot.invalid",
        from: "<sip:caller@pivot.invalid>",
        to: "<sip:callee@pivot.invalid>",
    };
    let mut uac = stack("A", "r1a2b3");
    let stated = [TemplateHeader::frozen("Max-Forwards", "0")];
    let invite = uac
        .out_of_dialog(Method::Invite, &addresses, &stated, Vec::new(), None, None)
        .expect("the caller composes its INVITE");
    let hops: Vec<String> =
        invite.raw_text(sip_message::HeaderName::MaxForwards).map(|s| s.to_string()).collect();
    assert_eq!(hops, ["0"], "one Max-Forwards, the stated count");
    let plain = stack("A", "r1a2b4")
        .out_of_dialog(Method::Invite, &addresses, &[], Vec::new(), None, None)
        .expect("the caller composes its INVITE");
    assert_eq!(header(&plain, sip_message::HeaderName::MaxForwards), "70");
    for bad in ["256", "-1", "seventy"] {
        let refused = stack("A", "r1a2b5").out_of_dialog(
            Method::Invite,
            &addresses,
            &[TemplateHeader::frozen("Max-Forwards", bad)],
            Vec::new(),
            None,
            None,
        );
        assert!(matches!(refused, Err(StackError::Unbuilt { .. })), "{bad}: {refused:?}");
    }
}

mod rack_queue;
mod rseq_reuse;
