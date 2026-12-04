//! In-dialog requests of a call across two homes that a party of the south
//! network writes in alice's dialog, which lives on the north home, and
//! sends the south home: each is answered 481 from the south home and acts
//! on nothing of the call, whatever call mark its Request-URI bears. It
//! ends no leg, refreshes no liveness the reaper reads, and spends nothing
//! of the call's lifetime cap (RFC 3261 §12.2.2).

use std::net::SocketAddr;
use std::time::Duration;

use b2bua_harness::{stated, stated_by_response, HomeRoutes};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Agent, Dialog, ServerTxn, WaiverScope};
use sip_message::{SipMessage, SipResponse};

use super::{TwoHomes, NORTH, SOUTH};

/// What alice's dialog states, as her 2xx showed it, and the Request-URI
/// each leg's Contact gave its peer: an in-dialog request written by hand,
/// sent by any party.
pub(super) struct Stated {
    call_id: String,
    from: String,
    to: String,
    pub(super) alices_target: String,
    pub(super) bobs_target: String,
    pub(super) bobs_call_id: String,
}

/// The URI inside `contact`'s angle brackets.
fn uri_of(contact: &str) -> String {
    let start = contact.find('<').map_or(0, |at| at + 1);
    let end = contact.find('>').unwrap_or(contact.len());
    contact[start..end].to_string()
}

impl Stated {
    /// alice's dialog as her 2xx `answer` showed it, and the Contact bob's
    /// INVITE `at_bob` gave him.
    fn of(answer: &SipResponse, at_bob: &ServerTxn) -> Self {
        let field = |name: &str| stated_by_response(answer, name).expect(name);
        let bobs_contact = stated(at_bob.request(), "Contact").expect("bob's INVITE's Contact");
        Self {
            call_id: field("Call-ID"),
            from: field("From"),
            to: field("To"),
            alices_target: uri_of(&field("Contact")),
            bobs_target: uri_of(&bobs_contact),
            bobs_call_id: stated(at_bob.request(), "Call-ID").expect("bob's INVITE's Call-ID"),
        }
    }

    /// alice's dialog stated under bob's leg's Call-ID instead of hers.
    fn under_bobs_call_id(&self) -> Self {
        self.under_call_id(&self.bobs_call_id)
    }

    /// alice's dialog stated under the Call-ID `call_id` instead of hers.
    pub(super) fn under_call_id(&self, call_id: &str) -> Self {
        Self {
            call_id: call_id.to_string(),
            from: self.from.clone(),
            to: self.to.clone(),
            alices_target: self.alices_target.clone(),
            bobs_target: self.bobs_target.clone(),
            bobs_call_id: self.bobs_call_id.clone(),
        }
    }

    /// An INFO `from` writes in alice's dialog at `cseq` on `branch`, to
    /// `target`.
    pub(super) fn info(&self, target: &str, from: &Agent, cseq: u32, branch: &str) -> Vec<u8> {
        self.request("INFO", target, from, cseq, branch)
    }

    /// An initial INVITE `from` sends under alice's Call-ID and From-tag at
    /// `cseq` on `branch`, to `target`: its To bears no tag.
    pub(super) fn initial_invite(
        &self,
        target: &str,
        from: &Agent,
        cseq: u32,
        branch: &str,
    ) -> Vec<u8> {
        let to = self.to.split(";tag=").next().unwrap_or(&self.to);
        format!(
            "INVITE {target} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {via};branch=z9hG4bK-{branch}\r\n\
             Max-Forwards: 70\r\n\
             From: {from_header}\r\n\
             To: {to}\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: {cseq} INVITE\r\n\
             Contact: <sip:{name}@{via}>\r\n\
             Content-Length: 0\r\n\r\n",
            via = from.addr(),
            name = from.name(),
            from_header = self.from,
            call_id = self.call_id,
        )
        .into_bytes()
    }

    /// The ACK `from` owes the non-2xx final `answer` to its INVITE
    /// [`initial_invite`](Self::initial_invite) sent to `target` on `branch`
    /// (RFC 3261 §17.1.1.3).
    pub(super) fn ack_of(
        &self,
        target: &str,
        from: &Agent,
        answer: &SipResponse,
        branch: &str,
    ) -> Vec<u8> {
        format!(
            "ACK {target} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {via};branch=z9hG4bK-{branch}\r\n\
             Max-Forwards: 70\r\n\
             From: {from_header}\r\n\
             To: {to}\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: {cseq} ACK\r\n\
             Content-Length: 0\r\n\r\n",
            via = from.addr(),
            from_header = self.from,
            to = stated_by_response(answer, "To").expect("the final's To"),
            call_id = self.call_id,
            cseq = answer.cseq().seq(),
        )
        .into_bytes()
    }

    fn request(
        &self,
        method: &str,
        target: &str,
        from: &Agent,
        cseq: u32,
        branch: &str,
    ) -> Vec<u8> {
        format!(
            "{method} {target} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {via};branch=z9hG4bK-{branch}\r\n\
             Max-Forwards: 70\r\n\
             From: {from}\r\n\
             To: {to}\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: {cseq} {method}\r\n\
             Content-Length: 0\r\n\r\n",
            via = from.addr(),
            from = self.from,
            to = self.to,
            call_id = self.call_id,
        )
        .into_bytes()
    }
}

/// The statuses of the responses queued at `agent`; a request queued there
/// fails the test.
pub(super) async fn answers(agent: &Agent) -> Vec<u16> {
    let mut statuses = Vec::new();
    while let Some(message) = agent.take_queued().await {
        match message {
            SipMessage::Response(resp) => statuses.push(resp.status()),
            SipMessage::Request(req) => panic!("{} got a {} request", agent.name(), req.method()),
        }
    }
    statuses
}

/// alice calls bob across the homes and the call is answered: her dialog
/// as stated, and hers to end.
pub(super) async fn answered(run: &TwoHomes) -> (Stated, Dialog) {
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let answer = call.expect(200).await;
    let dialog = call.ack().await;
    bob.receive("ACK").await;
    (Stated::of(&answer, &uas), dialog)
}

/// alice hangs up her call through the node, bob answering.
pub(super) async fn hang_up(run: &TwoHomes, dialog: &mut Dialog) {
    let mut bye = dialog.bye().await;
    run.bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
}

/// carol writes in alice's dialog and sends it to the home her own network
/// faces, not to the target the dialog names: the deviation under test.
fn waive_carols_writing(run: &TwoHomes) {
    waive_writing(run, "carol");
}

/// `party` writes in a dialog it is no party to and sends it to the home its
/// own network faces, not to the target the dialog names: the deviation
/// under test.
pub(super) fn waive_writing(run: &TwoHomes, party: &str) {
    let why =
        "a party sends a request of another's dialog to its own home: the deviation under test";
    for rule in ["mid-dialog-wire-destination", "mid-dialog-tags"] {
        run.h.waive(WaiverScope::rule(rule, why).on_party(party).conditional());
    }
}

pub(super) fn routes(p: &super::Parties) -> HomeRoutes {
    HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH)
}

/// carol sends the south home a BYE in alice's dialog: 481 from the south
/// home, no BYE reaches bob, and the call lives until alice hangs up.
#[tokio::test(start_paused = true)]
async fn a_bye_in_a_dialog_of_the_other_home_ends_nothing() {
    let run = TwoHomes::start("two-homes-wrong-home-bye", routes).await;
    waive_carols_writing(&run);
    let (stated, mut dialog) = answered(&run).await;
    let south: SocketAddr = run.sut.home_addr(SOUTH);
    let cseq = dialog.local_cseq() + 1;
    let bye = stated.request("BYE", &stated.alices_target, &run.carol, cseq, "wrong-home-bye");
    run.carol.try_send_datagram(&bye, south).await.expect("carol's BYE leaves");
    run.h.advance(Duration::from_millis(500)).await;
    assert_eq!(answers(&run.carol).await, vec![481], "the south home holds no leg of that dialog");
    assert!(run.bob.take_queued().await.is_none(), "no BYE reaches bob");
    assert_eq!(run.sut.metrics().wrong_home_requests_total(), 1, "counted");
    hang_up(&run, &mut dialog).await;
    run.finish().await;
}

/// carol sends the south home a BYE whose Request-URI bears the call mark of
/// alice's leg and whose tags are alice's dialog's, under the Call-ID of
/// bob's leg, which lives on the south home: the leg its mark names lives
/// on the north home, so it ends nothing and draws 481 from the south home.
#[tokio::test(start_paused = true)]
async fn a_bye_bearing_the_mark_of_a_leg_of_the_other_home_ends_nothing() {
    let run = TwoHomes::start("two-homes-wrong-home-mark", routes).await;
    waive_carols_writing(&run);
    let (stated, mut dialog) = answered(&run).await;
    let south = run.sut.home_addr(SOUTH);
    let cseq = dialog.local_cseq() + 1;
    let forged = stated.under_bobs_call_id();
    let bye = forged.request("BYE", &stated.alices_target, &run.carol, cseq, "marked-bye");
    run.carol.try_send_datagram(&bye, south).await.expect("carol's BYE leaves");
    run.h.advance(Duration::from_millis(500)).await;
    assert_eq!(answers(&run.carol).await, vec![481], "its mark names a leg of the north home");
    assert!(run.bob.take_queued().await.is_none(), "no BYE reaches bob");
    hang_up(&run, &mut dialog).await;
    run.finish().await;
}

/// carol sends the south home an ACK in alice's dialog: no ACK is ever
/// answered (RFC 3261 §17.1.1.3), so it is dropped, counted, and nothing
/// reaches bob.
#[tokio::test(start_paused = true)]
async fn an_ack_in_a_dialog_of_the_other_home_is_dropped() {
    let run = TwoHomes::start("two-homes-wrong-home-ack", routes).await;
    waive_carols_writing(&run);
    let (stated, mut dialog) = answered(&run).await;
    let south = run.sut.home_addr(SOUTH);
    let cseq = dialog.local_cseq();
    let ack = stated.request("ACK", &stated.alices_target, &run.carol, cseq, "wrong-home-ack");
    run.carol.try_send_datagram(&ack, south).await.expect("carol's ACK leaves");
    run.h.advance(Duration::from_millis(500)).await;
    assert!(answers(&run.carol).await.is_empty(), "an ACK draws no answer");
    assert!(run.bob.take_queued().await.is_none(), "no ACK reaches bob");
    assert_eq!(run.sut.metrics().wrong_home_requests_total(), 1, "counted");
    hang_up(&run, &mut dialog).await;
    run.finish().await;
}

/// The reaper ends a call whose parties went silent one idle window after
/// their last message (ADR-0020). carol's INFOs in alice's dialog, on the
/// south home every 20 s, refresh nothing: the call is reaped at the sweep
/// that would reap it without them, as a call of SIP-dead parties, its CDR
/// naming the reap.
#[tokio::test(start_paused = true)]
async fn requests_on_the_other_home_keep_no_idle_call_alive() {
    let run = TwoHomes::start_with("two-homes-wrong-home-idle", routes, |sut| {
        sut.tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.reaper_idle_max_sec = 60;
            c.reaper_sweep_interval_sec = 30;
        })
    })
    .await;
    waive_carols_writing(&run);
    let (stated, dialog) = answered(&run).await;
    let south = run.sut.home_addr(SOUTH);
    let mut cseq = dialog.local_cseq();
    for _ in 0..4 {
        run.h.advance(Duration::from_secs(20)).await;
        cseq += 1;
        let info = stated.info(&stated.alices_target, &run.carol, cseq, &format!("idle-{cseq}"));
        run.carol.try_send_datagram(&info, south).await.expect("carol's INFO leaves");
    }
    run.h.advance(Duration::from_secs(15)).await;
    assert_eq!(answers(&run.carol).await, vec![481; 4], "each is answered 481");
    let reaped = run.sut.cdr_records();
    assert_eq!(reaped.len(), 1, "the call is reaped at the sweep 60 s past its last message");
    let reasons = reaped[0].events.iter().filter_map(|e| e.reason.as_deref()).collect::<Vec<_>>();
    assert!(reasons.contains(&"reaper-stale"), "the CDR names the reap: {reasons:?}");
    run.finish().await;
}

/// carol floods alice's dialog on the south home past the call's lifetime
/// cap of 20 messages, half her INFOs bearing alice's leg's call mark, half
/// bob's: none is offered to the call, which the cap never ends; alice
/// hangs up.
#[tokio::test(start_paused = true)]
async fn requests_on_the_other_home_spend_nothing_of_the_lifetime_cap() {
    let run = TwoHomes::start_with("two-homes-wrong-home-cap", routes, |sut| {
        sut.tune(|c| {
            c.max_messages_per_call_lifetime = 20;
            c.reaper_sweep_interval_sec = 3_600;
        })
    })
    .await;
    waive_carols_writing(&run);
    let (stated, mut dialog) = answered(&run).await;
    let south = run.sut.home_addr(SOUTH);
    let base = dialog.local_cseq();
    for cseq in base + 1..=base + 30 {
        let target = if cseq % 2 == 0 { &stated.alices_target } else { &stated.bobs_target };
        let info = stated.info(target, &run.carol, cseq, &format!("flood-{cseq}"));
        run.carol.try_send_datagram(&info, south).await.expect("carol's INFO leaves");
    }
    run.h.advance(Duration::from_millis(500)).await;
    assert_eq!(answers(&run.carol).await, vec![481; 30], "each is answered 481");
    assert_eq!(run.sut.metrics().message_cap_lifetime_crossed_total(), 0, "the cap is not crossed");
    assert!(run.bob.take_queued().await.is_none(), "nothing reaches bob");
    assert_eq!(run.sut.metrics().wrong_home_requests_total(), 30, "each is counted");
    hang_up(&run, &mut dialog).await;
    run.finish().await;
}
