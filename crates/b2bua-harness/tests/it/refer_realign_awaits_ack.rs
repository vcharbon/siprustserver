//! A blind transfer whose a-realign comes due while the transferee's ACK is
//! in flight (RFC 3261 §14.1).
//!
//! A re-INVITEs B, B answers 200 and the stack relays that 2xx to A; A's ACK
//! of it is in flight when B's REFER reaches the stack, and C answers its
//! INVITE and the c-realign re-INVITE inside that window. The 2xx this stack
//! sent A awaits her ACK, so an INVITE transaction is in progress on her
//! dialog: the a-realign re-INVITE waits for her ACK and leaves on it, carrying
//! C's description, and the transfer completes. A repeat of her ACK releases
//! nothing more, and a copy of an earlier 2xx of hers completes no transfer.
//! Where B refuses her re-INVITE instead, her ACK of the refusal ends her
//! transaction (§14.1 rule 2): the a-realign re-INVITE leaves on that ACK.
//! Where B re-INVITEs instead and his ACK of A's 2xx is in flight, her dialog
//! awaits that ACK: the a-realign re-INVITE leaves once the stack relayed it
//! to her. Where her ACK never comes, the a-realign watchdog rolls the
//! transfer back; C gets the held ACK of its offering c-realign 2xx answering
//! that offer rejecting every stream ahead of the rollback's BYE.

use std::net::SocketAddr;
use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use call::CdrEventType;

use crate::common::held_acks::{acks_held, reinvite_acks_held};
use crate::common::sdp::apart_from_origin;
use crate::common::transfer::transferee_answers;
use scenario_harness::{Agent, Dialog, Harness, ServerTxn, WaiverScope};
use sip_message::generators::InDialogMethod;
use sip_net_testkit::RecordedSipEntry;

/// A's offer in her INVITE, where she makes one.
const ALICE_OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// B's answer to [`ALICE_OFFER`].
const BOB_ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// B's offer in the 2xx to A's offerless INVITE.
const BOB_OFFER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// A's answer to [`BOB_OFFER`], in her ACK.
const ALICE_ANSWER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// A's description in the re-INVITE exchange before the REFER, her session
/// one version up: her offer, or her answer where B re-INVITEs.
const ALICE_SECOND: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// B's description in that exchange, his session one version up: his
/// answer, or his offer where he re-INVITEs.
const BOB_SECOND: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// C's answer in the 2xx to the INVITE that dials it with A's offer.
const CHARLIE_FIRST_ANSWER: &str = "v=0\r\no=charlie 9 8 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// C's offer in the 2xx to the offerless INVITE that dials it.
const CHARLIE_FIRST_OFFER: &str = "v=0\r\no=charlie 9 8 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// C's offer in the 2xx to the offerless c-realign re-INVITE.
const CHARLIE_REALIGN_OFFER: &str = "v=0\r\no=charlie 9 9 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// A's answer to the a-realign re-INVITE, her session one version past
/// [`ALICE_SECOND`].
const ALICE_REALIGN_ANSWER: &str = "v=0\r\no=alice 1 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// RFC 3261's T1: the first rung of the stack's 2xx ladder toward A
/// (§13.3.1.4).
const T1: Duration = Duration::from_millis(500);

/// How long the fabric holds the re-inviter's ACK of the 2xx to the re-INVITE
/// before the REFER: past the REFER, C's INVITE and the c-realign round trips
/// on the harness's 1 ms hops, inside T1, so no 2xx is re-sent meanwhile.
const ACK_HELD: Duration = Duration::from_millis(100);

/// How long the fabric holds A's first ACK when she repeats it: past T1, so
/// the stack's 2xx copy draws her second ACK while the first is in flight.
const FIRST_ACK_HELD_PAST_T1: Duration = Duration::from_millis(600);

/// How long the fabric holds A's second ACK: it arrives after the first has
/// released the a-realign, while that re-INVITE awaits A's final.
const REPEAT_HELD: Duration = Duration::from_millis(200);

/// Past the transfer's round trips on the harness's 1 ms hops, inside
/// [`ACK_HELD`].
const PAST_THE_TRANSFERS_ROUND_TRIPS: Duration = Duration::from_millis(20);

/// The a-realign watchdog, C's c-realign 2xx offering: 60·T1, four T1
/// inside C's 64·T1 give-up on that 2xx (RFC 3261 §13.3.1.4), and inside the
/// stack's own 64·T1 wait for A's ACK.
const HOLD_BOUND: Duration = Duration::from_secs(30);

/// The defect the one-INVITE guard reports for a refused re-INVITE (ADR-0064).
const DEFECT: &str = "one-invite-in-progress-per-dialog";

/// Who makes the first offer of the A↔B call. Either way the c-realign
/// re-INVITE carries none, C offers in its 2xx and the ACK of that 2xx waits
/// for A's answer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FirstOffer {
    /// A's INVITE carries it: C is dialled on a held offer and answers it.
    Transferee,
    /// A's INVITE carries none: C is dialled with no offer and offers in its
    /// 2xx.
    Callee,
}

/// The parties once C has answered the c-realign re-INVITE, with the ACK of
/// the 2xx to the re-INVITE before the REFER not yet at the stack.
struct ARealignDue {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    bob: Agent,
    charlie: Agent,
    alice_dialog: Dialog,
    c_realign: ServerTxn,
    /// Who sent the re-INVITE before the REFER.
    reinviter: SocketAddr,
    /// The CSeq number of that re-INVITE, which its ACK carries.
    reinvite_cseq: u32,
    /// The final status the stack relayed the re-inviter.
    reinvite_final: u16,
}

impl ARealignDue {
    /// Every datagram `from` sent `to` whose start line begins `start`, on
    /// CSeq number `cseq` when one is given, first sends only (no re-emitted
    /// copy), with its place on the wire.
    fn sent(
        &self,
        from: SocketAddr,
        to: SocketAddr,
        start: &str,
        cseq: Option<u32>,
    ) -> Vec<(usize, RecordedSipEntry)> {
        self.h
            .wire_entries()
            .into_iter()
            .enumerate()
            .filter(|(_, e)| e.from == from && e.to == to && e.reemit.is_none())
            .filter(|(_, e)| e.raw.starts_with(start.as_bytes()))
            .filter(|(_, e)| {
                cseq.is_none_or(|n| sip_message::sniff::cseq_number(&e.raw) == Some(n))
            })
            .collect()
    }

    /// Every INVITE the stack sent A once it answered the re-INVITE before
    /// the REFER: the a-realign re-INVITEs.
    fn invites_to_alice(&self) -> Vec<(usize, RecordedSipEntry)> {
        let status = format!("SIP/2.0 {} ", self.reinvite_final);
        let answered =
            self.sent(self.b2bua.addr, self.reinviter, &status, Some(self.reinvite_cseq));
        let after = answered.first().map_or(0, |(at, _)| *at);
        let invites = self.sent(self.b2bua.addr, self.alice.addr(), "INVITE ", None);
        invites.into_iter().filter(|(at, _)| *at > after).collect()
    }

    /// Every ACK the re-inviter sent of the 2xx to the re-INVITE before the
    /// REFER.
    fn reinviters_acks(&self) -> Vec<(usize, RecordedSipEntry)> {
        self.sent(self.reinviter, self.b2bua.addr, "ACK ", Some(self.reinvite_cseq))
    }

    /// Every response the stack sent the re-inviter on an ACK of his: none
    /// where it holds to RFC 3261 §17.1.1.3, an ACK drawing no response.
    fn responses_to_reinviters_acks(&self) -> Vec<String> {
        self.sent(self.b2bua.addr, self.reinviter, "SIP/2.0 ", None)
            .iter()
            .filter(|(_, e)| {
                sip_message::sniff::cseq_method_token(&e.raw).as_deref() == Some("ACK")
            })
            .map(|(_, e)| sip_message::sniff::first_line(&e.raw))
            .collect()
    }

    /// Every ACK the stack sent A: the ACKs it relayed her of her 2xx to B's
    /// re-INVITE, then those of her 2xx to the a-realign re-INVITE.
    fn acks_to_alice(&self) -> Vec<(usize, RecordedSipEntry)> {
        self.sent(self.b2bua.addr, self.alice.addr(), "ACK ", None)
    }

    /// Every ACK the stack sent C on the c-realign re-INVITE's CSeq.
    fn c_realign_acks(&self) -> Vec<(usize, RecordedSipEntry)> {
        let cseq = Some(self.c_realign.request().cseq().seq());
        self.sent(self.b2bua.addr, self.charlie.addr(), "ACK ", cseq)
    }

    /// No re-INVITE was refused so far: the one-INVITE guard reported nothing.
    fn assert_no_refusal(&mut self) {
        let refused: Vec<String> = self
            .b2bua
            .take_model_violations()
            .iter()
            .map(|v| v.lines().next().unwrap_or_default().to_string())
            .collect();
        assert!(
            refused.is_empty(),
            "the a-realign re-INVITE waits for A's ACK, never asked while her 2xx \
             awaits it ({DEFECT}): {refused:?}"
        );
    }
}

/// Who re-INVITEs before the REFER, with an offer the other party answers
/// 200.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReInviter {
    /// A: the stack relays B's 2xx to her and her dialog awaits her ACK.
    Transferee,
    /// B: the stack relays A's 2xx to him and her dialog awaits his ACK,
    /// which the stack relays to her.
    Referrer,
}

/// How the call runs up to C's answer to the c-realign re-INVITE.
#[derive(Clone, Copy)]
struct Setup {
    /// Who makes the first offer of the A↔B call.
    first: FirstOffer,
    /// Who re-INVITEs before the REFER.
    reinviter: ReInviter,
    /// How the fabric holds the re-inviter's ACKs of that re-INVITE's 2xx.
    holds: &'static [Duration],
    /// Whether the re-inviter ACKs that 2xx.
    acks: bool,
    /// The other party's final to that re-INVITE: 200 with its answer, or a
    /// refusal, whose ACK the re-inviter's transaction sends hop by hop (RFC
    /// 3261 §17.1.1.3).
    answer: u16,
    /// Whether B refreshes the session first: his re-INVITE re-offers his
    /// description unchanged, A answers hers unchanged (RFC 3264 §8) and B
    /// ACKs at once. Only where A re-INVITEs before the REFER, so the fabric
    /// holds none of B's ACKs.
    refresh: bool,
    /// How long C waits before answering the c-realign re-INVITE, where it
    /// does not answer at once.
    c_answers_after: Option<Duration>,
}

impl Setup {
    /// The first offer as `first` has it; A re-INVITEs and ACKs the 2xx over
    /// a fabric holding her ACKs as `holds` says; B answers 200; no refresh;
    /// C answers the c-realign re-INVITE at once.
    fn alice_acks_held(first: FirstOffer, holds: &'static [Duration]) -> Self {
        let reinviter = ReInviter::Transferee;
        Setup {
            first,
            reinviter,
            holds,
            acks: true,
            answer: 200,
            refresh: false,
            c_answers_after: None,
        }
    }

    /// [`Setup::alice_acks_held`] where B re-INVITEs, his ACKs held.
    fn bob_acks_held(first: FirstOffer, holds: &'static [Duration]) -> Self {
        Setup { reinviter: ReInviter::Referrer, ..Setup::alice_acks_held(first, holds) }
    }
}

/// A INVITEs B, with the first offer as `setup` has it, and the call is set
/// up; B refreshes the session where `setup` says. The re-inviter `setup`
/// names re-INVITEs with an offer, the other party answers 200 and the
/// re-inviter receives it and ACKs it as `setup` says. B REFERs A to C right
/// after that 200; the stack dials C, C answers and B is told the transfer
/// succeeded; C offers in its 2xx to the c-realign re-INVITE, whose ACK waits
/// for A's answer. The stack runs its production keepalive
/// interval, past every scenario's span.
async fn a_realign_due(name: &str, n: u16, setup: Setup) -> ARealignDue {
    let Setup { first, reinviter, holds, acks, answer, refresh, c_answers_after } = setup;
    let (alice_port, bob_port, b2bua_port, charlie_port) = (5641 + n, 5651 + n, 5661 + n, 5671 + n);
    let alice_addr: SocketAddr = format!("127.0.0.1:{alice_port}").parse().expect("an address");
    let bob_addr: SocketAddr = format!("127.0.0.1:{bob_port}").parse().expect("an address");
    let (reinviter_addr, held) = match reinviter {
        ReInviter::Transferee => (alice_addr, reinvite_acks_held(alice_addr, holds)),
        ReInviter::Referrer => (bob_addr, acks_held(bob_addr, holds)),
    };
    let h = Harness::with_transit_delay_and_send_delay(name, 1, held);
    let alice = h.agent("alice", &alice_addr.to_string()).await;
    let bob = h.agent("bob", &bob_addr.to_string()).await;
    let charlie = h.agent("charlie", &format!("127.0.0.1:{charlie_port}")).await.transfer_target();
    let production = b2bua::B2buaConfig::default().keepalive_interval_sec;
    let b2bua = B2buaSut::route_all_with_refer("127.0.0.1", bob_port)
        .tune(move |c| c.keepalive_interval_sec = production)
        .start(&h, "b2bua", &format!("127.0.0.1:{b2bua_port}"))
        .await;

    let (offer, bobs_sdp, alices_answer) = match first {
        FirstOffer::Transferee => (Some(ALICE_OFFER), BOB_ANSWER, None),
        FirstOffer::Callee => (None, BOB_OFFER, Some(ALICE_ANSWER)),
    };
    let invite = alice.invite(&bob).through(b2bua.addr);
    let invite = match offer {
        Some(sdp) => invite.with_sdp(sdp),
        None => invite,
    };
    let mut call = invite.send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(200, "OK").with_sdp(bobs_sdp).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack_with(alices_answer).await;
    bob.receive("ACK").await;
    let mut bob_dialog = bob_uas.dialog();
    if refresh {
        let alices_sdp = offer.or(alices_answer).expect("A's description");
        let mut refresh = bob_dialog.request(InDialogMethod::Invite, Some(bobs_sdp)).await;
        alice.receive("INVITE").await.respond(200, "OK").with_sdp(alices_sdp).await;
        refresh.expect(200).await;
        bob_dialog.ack(None).await;
        alice.receive("ACK").await;
    }

    let reinvite_cseq = match reinviter {
        ReInviter::Transferee => {
            let mut reinvite =
                alice_dialog.request(InDialogMethod::Invite, Some(ALICE_SECOND)).await;
            let cseq = reinvite.sent_invite().expect("A's re-INVITE").cseq().seq();
            let mut at_bob = bob.receive("INVITE").await;
            if answer == 200 {
                at_bob.respond(200, "OK").with_sdp(BOB_SECOND).await;
            } else {
                at_bob.respond(answer, "Not Acceptable Here").await;
            }
            reinvite.expect(answer).await;
            if acks && answer == 200 {
                alice_dialog.ack(None).await;
            }
            cseq
        }
        ReInviter::Referrer => {
            let mut reinvite = bob_dialog.request(InDialogMethod::Invite, Some(BOB_SECOND)).await;
            let cseq = reinvite.sent_invite().expect("B's re-INVITE").cseq().seq();
            alice.receive("INVITE").await.respond(200, "OK").with_sdp(ALICE_SECOND).await;
            reinvite.expect(200).await;
            if acks {
                bob_dialog.ack(None).await;
            }
            cseq
        }
    };

    let x_api_call = format!(
        r#"{{"refer_key":"refer-allow-c","destination":{{"host":"127.0.0.1","port":{charlie_port}}}}}"#
    );
    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &format!("<sip:charlie@127.0.0.1:{charlie_port}>"))
        .with_header("X-Api-Call", &x_api_call)
        .send()
        .await;
    refer.expect(202).await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;

    let mut charlie_uas = charlie.receive("INVITE").await;
    let first_sdp = match first {
        FirstOffer::Transferee => CHARLIE_FIRST_ANSWER,
        FirstOffer::Callee => CHARLIE_FIRST_OFFER,
    };
    charlie_uas.respond(200, "OK").with_sdp(first_sdp).await;
    charlie.receive("ACK").await;
    let mut success = bob.receive("NOTIFY").await;
    let sipfrag = String::from_utf8_lossy(success.request().body()).into_owned();
    assert!(sipfrag.starts_with("SIP/2.0 200"), "B is told the transfer succeeded: {sipfrag:?}");
    success.respond(200, "OK").await;

    let mut c_realign = charlie.receive("INVITE").await;
    if let Some(wait) = c_answers_after {
        h.advance(wait).await;
    }
    assert!(c_realign.request().body().is_empty(), "the c-realign re-INVITE carries no offer");
    c_realign.respond(200, "OK").with_sdp(CHARLIE_REALIGN_OFFER).await;
    ARealignDue {
        h,
        b2bua,
        alice,
        bob,
        charlie,
        alice_dialog,
        c_realign,
        reinviter: reinviter_addr,
        reinvite_cseq,
        reinvite_final: answer,
    }
}

/// The call's CDR events, as `(type, reason)` in the order written.
fn cdr_events(b2bua: &B2buaSut) -> Vec<(CdrEventType, Option<String>)> {
    b2bua
        .cdr_records()
        .iter()
        .flat_map(|r| r.events.iter().map(|e| (e.event_type, e.reason.clone())))
        .collect()
}

/// Whether `sdp` lists media, every stream of it at port 0 (RFC 3264 §6).
fn rejects_every_stream(sdp: &str) -> bool {
    let ports: Vec<&str> = sdp
        .lines()
        .filter_map(|l| l.strip_prefix("m="))
        .map(|m| m.split(' ').nth(1).unwrap_or_default())
        .collect();
    !ports.is_empty() && ports.iter().all(|p| *p == "0")
}

/// A receives the a-realign re-INVITE, carrying C's offer of the c-realign
/// 2xx, and answers it: the stack ACKs her, ACKs C carrying her answer,
/// releases B and the transfer completes. A's BYE then ends the call on C,
/// and the call reaps fully.
async fn transfer_completes(mut t: ARealignDue, mut a_realign: ServerTxn) {
    assert_eq!(
        apart_from_origin(&String::from_utf8_lossy(a_realign.request().body())),
        apart_from_origin(CHARLIE_REALIGN_OFFER),
        "the a-realign re-INVITE carries C's offer of its c-realign 2xx"
    );
    transferee_answers(&mut a_realign, &t.alice, &t.charlie, ALICE_REALIGN_ANSWER).await;
    assert_eq!(t.c_realign_acks().len(), 1, "one ACK of C's c-realign 2xx");
    t.bob.receive("BYE").await.respond(200, "OK").await;
    let mut alice_bye = t.alice_dialog.bye().await;
    t.charlie.receive("BYE").await.respond(200, "OK").await;
    alice_bye.expect(200).await;

    t.assert_no_refusal();
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    let events = cdr_events(&t.b2bua);
    assert!(
        events.iter().any(|(_, r)| r.as_deref() == Some("transfer-completed")),
        "the transfer completes: {events:?}"
    );
    let _ = t.h.finish().await;
}

/// A's ACK of her re-INVITE's 2xx is in flight while B REFERs, C answers
/// its INVITE and the c-realign re-INVITE: the a-realign re-INVITE does not
/// leave while the stack's 2xx to A awaits that ACK, and leaves once it
/// arrives, the ACK relayed to B; the transfer completes. Under `first`.
async fn the_a_realign_leaves_on_the_transferees_ack(name: &str, n: u16, first: FirstOffer) {
    let mut t = a_realign_due(name, n, Setup::alice_acks_held(first, &[ACK_HELD])).await;

    t.h.advance(PAST_THE_TRANSFERS_ROUND_TRIPS).await;
    t.assert_no_refusal();
    assert!(t.invites_to_alice().is_empty(), "no a-realign re-INVITE before A's ACK arrives");
    assert!(t.c_realign_acks().is_empty(), "C's ACK waits for A's answer");

    t.bob.receive("ACK").await;
    let a_realign = t.alice.receive("INVITE").await;
    let acks = t.reinviters_acks();
    let invites = t.invites_to_alice();
    assert_eq!((acks.len(), invites.len()), (1, 1), "one ACK of A's, one a-realign re-INVITE");
    let arrived_ms = acks[0].1.sent_ms + ACK_HELD.as_millis() as u64;
    assert!(
        invites[0].1.sent_ms >= arrived_ms,
        "the a-realign re-INVITE leaves on A's ACK: sent at {} ms, the ACK arrived at {arrived_ms} ms",
        invites[0].1.sent_ms
    );
    transfer_completes(t, a_realign).await;
}

/// [`the_a_realign_leaves_on_the_transferees_ack`] where A's INVITE made the
/// first offer: C offers in the c-realign 2xx, the parked a-realign re-INVITE
/// carries that offer, and C's ACK, held for A's answer, carries it.
#[tokio::test(start_paused = true)]
async fn the_a_realign_leaves_on_the_transferees_ack_her_invite_offering() {
    let name = "refer-realign-awaits-ack";
    the_a_realign_leaves_on_the_transferees_ack(name, 0, FirstOffer::Transferee).await;
}

/// [`the_a_realign_leaves_on_the_transferees_ack`] where B made the first
/// offer: the same, C dialled with no offer.
#[tokio::test(start_paused = true)]
async fn the_a_realign_leaves_on_the_transferees_ack_her_invite_offerless() {
    let name = "refer-realign-awaits-ack-c-offers";
    the_a_realign_leaves_on_the_transferees_ack(name, 3, FirstOffer::Callee).await;
}

/// B refuses A's re-INVITE `488` and the stack relays the refusal to her; her
/// ACK of it is in flight, hop by hop, while B REFERs, C answers its INVITE
/// and the c-realign re-INVITE. Her INVITE server transaction at the stack
/// awaits that ACK, so no re-INVITE of the stack's may leave on her dialog
/// (RFC 3261 §14.1 rule 2): the a-realign re-INVITE leaves once her ACK
/// arrives, the ACK relayed to no one, and the transfer completes.
#[tokio::test(start_paused = true)]
async fn the_a_realign_leaves_on_the_transferees_ack_of_a_refusal() {
    let name = "refer-realign-awaits-refusal-ack";
    let setup =
        Setup { answer: 488, ..Setup::alice_acks_held(FirstOffer::Transferee, &[ACK_HELD]) };
    let mut t = a_realign_due(name, 9, setup).await;

    t.h.advance(PAST_THE_TRANSFERS_ROUND_TRIPS).await;
    t.assert_no_refusal();
    assert!(
        t.invites_to_alice().is_empty(),
        "no a-realign re-INVITE before A's ACK of the refusal arrives"
    );

    let a_realign = t.alice.receive("INVITE").await;
    let acks = t.reinviters_acks();
    let invites = t.invites_to_alice();
    assert_eq!((acks.len(), invites.len()), (1, 1), "one ACK of A's, one a-realign re-INVITE");
    let arrived_ms = acks[0].1.sent_ms + ACK_HELD.as_millis() as u64;
    assert!(
        invites[0].1.sent_ms >= arrived_ms,
        "the a-realign re-INVITE leaves on A's ACK: sent at {} ms, the ACK arrived at {arrived_ms} ms",
        invites[0].1.sent_ms
    );
    let to_bob = t.sent(t.b2bua.addr, t.bob.addr(), "ACK ", Some(t.reinvite_cseq));
    assert!(to_bob.is_empty(), "A's ACK of the refusal is hop by hop, never relayed to B");
    transfer_completes(t, a_realign).await;
}

/// [`the_a_realign_leaves_on_the_transferees_ack_of_a_refusal`], where the
/// fabric delivers a copy of A's earlier ACK, the one of her INVITE's 2xx,
/// while her ACK of the refusal is in flight: it confirms nothing, so the
/// a-realign re-INVITE goes on waiting. Her held ACK then releases it.
#[tokio::test(start_paused = true)]
async fn a_copy_of_an_earlier_ack_releases_nothing_while_a_refusal_awaits_its_ack() {
    let name = "refer-realign-awaits-refusal-ack-earlier-copy";
    let setup =
        Setup { answer: 488, ..Setup::alice_acks_held(FirstOffer::Transferee, &[ACK_HELD]) };
    let mut t = a_realign_due(name, 10, setup).await;

    let earlier = t.sent(t.alice.addr(), t.b2bua.addr, "ACK ", None);
    let earlier = earlier.first().expect("A's ACK of her INVITE's 2xx").1.raw.clone();
    t.alice.try_send_datagram(&earlier, t.b2bua.addr).await.expect("the copy leaves");
    t.h.advance(PAST_THE_TRANSFERS_ROUND_TRIPS).await;
    t.assert_no_refusal();
    assert!(t.invites_to_alice().is_empty(), "the earlier ACK's copy releases no re-INVITE");
    t.bob.drain().await;

    let a_realign = t.alice.receive("INVITE").await;
    assert_eq!(t.invites_to_alice().len(), 1, "the held ACK releases the a-realign re-INVITE");
    t.bob.drain().await;
    transfer_completes(t, a_realign).await;
}

/// B re-INVITEs before his REFER, and his ACK of A's 2xx is in flight while
/// C answers its INVITE and the c-realign re-INVITE: A's dialog awaits that
/// ACK, which the stack relays to her, so the a-realign re-INVITE does not
/// leave before it, and leaves once B's ACK is relayed to A; the transfer
/// completes.
#[tokio::test(start_paused = true)]
async fn the_a_realign_leaves_on_the_referrers_ack_relayed_to_the_transferee() {
    let name = "refer-realign-awaits-referrer-ack";
    let setup = Setup::bob_acks_held(FirstOffer::Transferee, &[ACK_HELD]);
    let mut t = a_realign_due(name, 6, setup).await;

    t.h.advance(PAST_THE_TRANSFERS_ROUND_TRIPS).await;
    t.assert_no_refusal();
    assert!(t.invites_to_alice().is_empty(), "no a-realign re-INVITE before B's ACK arrives");

    t.alice.receive("ACK").await;
    let a_realign = t.alice.receive("INVITE").await;
    let acks = t.reinviters_acks();
    let invites = t.invites_to_alice();
    assert_eq!((acks.len(), invites.len()), (1, 1), "one ACK of B's, one a-realign re-INVITE");
    let relayed = t.acks_to_alice();
    let relayed_at = relayed.last().expect("B's ACK relayed to A").0;
    assert!(
        relayed_at < invites[0].0,
        "the a-realign re-INVITE leaves after B's ACK, relayed to A"
    );
    transfer_completes(t, a_realign).await;
}

/// B re-INVITEs before his REFER, and his ACK of A's 2xx reaches the stack
/// while C is yet to answer the c-realign re-INVITE: the ACK draws no
/// response (RFC 3261 §17.1.1.3) and is relayed to A, so her dialog awaits
/// nothing once C answers, and the a-realign re-INVITE leaves on C's 2xx;
/// the transfer completes.
#[tokio::test(start_paused = true)]
async fn the_referrers_ack_arriving_while_c_realigns_is_relayed_to_the_transferee() {
    let name = "refer-realign-referrer-ack-in-c-realign";
    let setup = Setup {
        c_answers_after: Some(ACK_HELD * 2),
        ..Setup::bob_acks_held(FirstOffer::Transferee, &[ACK_HELD])
    };
    let mut t = a_realign_due(name, 7, setup).await;

    t.h.advance(PAST_THE_TRANSFERS_ROUND_TRIPS).await;
    t.assert_no_refusal();
    let summary = (
        t.reinviters_acks().len(),
        t.responses_to_reinviters_acks(),
        t.acks_to_alice().len(),
        t.invites_to_alice().len(),
    );
    assert_eq!(
        summary,
        (1, vec![], 1, 1),
        "B's one ACK draws no response and is relayed to A; one a-realign re-INVITE: {:?}",
        cdr_events(&t.b2bua)
    );
    t.alice.receive("ACK").await;
    let a_realign = t.alice.receive("INVITE").await;
    transfer_completes(t, a_realign).await;
}

/// B re-INVITEs before his REFER and the fabric holds his ACK past T1: the
/// stack re-sends A's 2xx to him, B ACKs the copy too, and his two ACKs
/// arrive in turn. The first is relayed to A and releases the a-realign
/// re-INVITE; the second, arriving while that re-INVITE awaits A's final,
/// draws no response (RFC 3261 §17.1.1.3), is owed A no more and releases
/// nothing more.
#[tokio::test(start_paused = true)]
async fn a_repeated_referrers_ack_releases_the_a_realign_once() {
    let name = "refer-realign-referrer-ack-repeat";
    let setup =
        Setup::bob_acks_held(FirstOffer::Transferee, &[FIRST_ACK_HELD_PAST_T1, REPEAT_HELD]);
    let mut t = a_realign_due(name, 8, setup).await;

    t.h.advance(T1).await;
    t.bob.drain_tu().await;
    assert_eq!(t.reinviters_acks().len(), 2, "B ACKs the stack's 2xx copy as well");
    t.assert_no_refusal();
    assert!(t.invites_to_alice().is_empty(), "no a-realign re-INVITE before B's ACK arrives");

    t.alice.receive("ACK").await;
    let a_realign = t.alice.receive("INVITE").await;
    t.h.advance(REPEAT_HELD).await;
    t.assert_no_refusal();
    let summary =
        (t.responses_to_reinviters_acks(), t.acks_to_alice().len(), t.invites_to_alice().len());
    assert_eq!(
        summary,
        (vec![], 1, 1),
        "B's repeated ACK draws no response, is not relayed to A again and releases no second \
         re-INVITE"
    );
    transfer_completes(t, a_realign).await;
}

/// While A's ACK of her re-INVITE's 2xx is in flight, the fabric delivers a
/// copy of her earlier ACK, the one of her INVITE's 2xx: it discharges
/// nothing, so the 2xx to her re-INVITE still awaits its ACK and the
/// a-realign re-INVITE goes on waiting. The held ACK then releases it.
#[tokio::test(start_paused = true)]
async fn a_copy_of_an_earlier_ack_releases_nothing() {
    let name = "refer-realign-awaits-ack-earlier-copy";
    let setup = Setup::alice_acks_held(FirstOffer::Transferee, &[ACK_HELD]);
    let mut t = a_realign_due(name, 4, setup).await;

    let earlier = t.sent(t.alice.addr(), t.b2bua.addr, "ACK ", None);
    let earlier = earlier.first().expect("A's ACK of her INVITE's 2xx").1.raw.clone();
    t.alice.try_send_datagram(&earlier, t.b2bua.addr).await.expect("the copy leaves");
    t.h.advance(PAST_THE_TRANSFERS_ROUND_TRIPS).await;
    t.assert_no_refusal();
    assert!(t.invites_to_alice().is_empty(), "the earlier ACK's copy releases no re-INVITE");
    t.bob.drain().await;

    let a_realign = t.alice.receive("INVITE").await;
    assert_eq!(t.invites_to_alice().len(), 1, "the held ACK releases the a-realign re-INVITE");
    t.bob.drain().await;
    transfer_completes(t, a_realign).await;
}

/// B refreshed the session earlier. While A's ACK of her re-INVITE's 2xx is
/// in flight, the fabric delivers a copy of A's 2xx to B's refresh (RFC 3261
/// §13.3.1.4): it answers no re-INVITE of the transfer, so it completes
/// nothing and B is not released. The held ACK then releases the a-realign
/// re-INVITE, and A's answer to it completes the transfer.
#[tokio::test(start_paused = true)]
async fn a_copy_of_an_earlier_2xx_completes_no_transfer() {
    let name = "refer-realign-awaits-ack-earlier-2xx";
    let setup =
        Setup { refresh: true, ..Setup::alice_acks_held(FirstOffer::Transferee, &[ACK_HELD]) };
    let mut t = a_realign_due(name, 5, setup).await;

    let earlier = t.sent(t.alice.addr(), t.b2bua.addr, "SIP/2.0 200 ", None);
    let earlier = earlier.first().expect("A's 2xx to B's refresh").1.raw.clone();
    t.alice.try_send_datagram(&earlier, t.b2bua.addr).await.expect("the copy leaves");
    t.h.advance(PAST_THE_TRANSFERS_ROUND_TRIPS).await;
    t.assert_no_refusal();
    let byes_to_bob = t.sent(t.b2bua.addr, t.bob.addr(), "BYE ", None);
    assert!(byes_to_bob.is_empty(), "the 2xx copy completes no transfer: B is not released");
    assert!(t.invites_to_alice().is_empty(), "no a-realign re-INVITE before A's ACK arrives");
    t.alice.drain().await;

    t.bob.receive("ACK").await;
    let a_realign = t.alice.receive("INVITE").await;
    assert_eq!(t.invites_to_alice().len(), 1, "the held ACK releases the a-realign re-INVITE");
    transfer_completes(t, a_realign).await;
}

/// The fabric holds A's ACK past T1: the stack re-sends its 2xx, A ACKs the
/// copy too, and her two ACKs arrive in turn. The first releases the
/// a-realign re-INVITE; the second, arriving while that re-INVITE awaits A's
/// final, releases nothing more.
#[tokio::test(start_paused = true)]
async fn a_repeated_ack_releases_the_a_realign_once() {
    let holds = &[FIRST_ACK_HELD_PAST_T1, REPEAT_HELD];
    let setup = Setup::alice_acks_held(FirstOffer::Transferee, holds);
    let mut t = a_realign_due("refer-realign-awaits-ack-repeat", 1, setup).await;

    t.h.advance(T1).await;
    t.alice.drain_tu().await;
    assert_eq!(t.reinviters_acks().len(), 2, "A ACKs the stack's 2xx copy as well");
    t.assert_no_refusal();
    assert!(t.invites_to_alice().is_empty(), "no a-realign re-INVITE before A's ACK arrives");

    t.bob.receive("ACK").await;
    let a_realign = t.alice.receive("INVITE").await;
    t.h.advance(REPEAT_HELD).await;
    t.assert_no_refusal();
    assert_eq!(t.invites_to_alice().len(), 1, "A's repeated ACK releases no second re-INVITE");
    t.bob.drain().await;
    transfer_completes(t, a_realign).await;
}

/// A's ACK of her re-INVITE's 2xx never comes, and C's c-realign 2xx offers:
/// the a-realign re-INVITE never leaves, and C's ACK waits for A's answer.
/// The watchdog fires [`HOLD_BOUND`] after C's 2xx: C's ACK answers its offer
/// rejecting every stream, ahead of the rollback's BYE to C, and the rollback
/// BYEs A and B.
#[tokio::test(start_paused = true)]
async fn the_watchdog_ends_an_a_realign_still_waiting_for_the_transferees_ack() {
    let setup = Setup { acks: false, ..Setup::alice_acks_held(FirstOffer::Callee, &[]) };
    let mut t = a_realign_due("refer-realign-awaits-ack-watchdog", 2, setup).await;
    t.h.waive(
        WaiverScope::rule(
            "no-ack-to-reinvite-2xx",
            "the transferee deliberately never ACKs her re-INVITE's 2xx; the watchdog ending that wait is under test",
        )
        .on_party("alice"),
    );

    t.h.advance(HOLD_BOUND - Duration::from_millis(500)).await;
    t.assert_no_refusal();
    assert!(t.invites_to_alice().is_empty(), "no a-realign re-INVITE without A's ACK");
    assert!(t.c_realign_acks().is_empty(), "C's ACK still waits for A's answer");
    t.alice.drain().await;
    t.bob.drain().await;

    t.h.advance(Duration::from_secs(1)).await;
    let ack = t.charlie.receive("ACK").await;
    let body = String::from_utf8_lossy(ack.request().body()).into_owned();
    assert!(
        rejects_every_stream(&body),
        "with A's answer never coming, C's ACK answers its offer rejecting every stream \
         (RFC 3261 §13.2.2.4, RFC 3264 §6): {body:?}"
    );
    t.charlie.receive("BYE").await.respond(200, "OK").await;
    let acks = t.c_realign_acks();
    let byes = t.sent(t.b2bua.addr, t.charlie.addr(), "BYE ", None);
    assert_eq!(acks.len(), 1, "one ACK of C's c-realign 2xx");
    assert!(
        byes.first().is_some_and(|(bye, _)| acks[0].0 < *bye),
        "C's ACK leaves before the rollback's BYE"
    );
    t.alice.receive("BYE").await.respond(200, "OK").await;
    t.bob.receive("ACK").await;
    t.bob.receive("BYE").await.respond(200, "OK").await;

    t.assert_no_refusal();
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    assert!(t.invites_to_alice().is_empty(), "the a-realign re-INVITE never left");
    let events = cdr_events(&t.b2bua);
    assert!(
        events.iter().any(|(e, r)| *e == CdrEventType::Timeout
            && r.as_deref() == Some("transfer-rollback-a-realign")),
        "the watchdog rolls the transfer back: {events:?}"
    );
    t.alice.drain().await;
    let _ = t.h.finish().await;
}
