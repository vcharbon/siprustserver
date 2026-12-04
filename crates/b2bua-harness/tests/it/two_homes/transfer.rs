//! A transfer across two homes (RFC 3515): the callee REFERs the caller to a
//! target the decision names, which the stack dials on the caller's home.
//! Every request the stack originates for it leaves from, and states, the
//! home of the leg it goes out on: the NOTIFYs to the referrer, the target's
//! INVITE with the held description of the caller's session, and the
//! re-INVITEs that realign the target and the caller.

use b2bua_harness::HomeRoutes;
use scenario_harness::{Agent, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::header::Event;

use super::{connections, ip_of, via_at, TwoHomes, HOME_NORTH, HOME_SOUTH, NORTH, SOUTH};

const OFFER: &str = "v=0\r\no=caller 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const ANSWER: &str = "v=0\r\no=callee 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const TARGET_ANSWER: &str = "v=0\r\no=target 9 8 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const TARGET_ACTIVE: &str = "v=0\r\no=target 9 9 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const CALLER_REALIGNED: &str = "v=0\r\no=caller 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// The parties of one transfer: who calls through which home, who answers
/// and REFERs, and the target the REFER names.
struct Transfer<'a> {
    caller: &'a Agent,
    through: &'a str,
    referrer: &'a Agent,
    target: Agent,
}

/// The `X-Api-Call` instruction authorizing a transfer to `target`.
fn allow(target: &Agent) -> String {
    let at = target.addr();
    format!(
        r#"{{"refer_key":"refer-allow-c","destination":{{"host":"{}","port":{}}}}}"#,
        at.ip(),
        at.port()
    )
}

/// The NOTIFY `txn` carries a refer subscription's state, from `home`.
fn assert_notify(txn: &ServerTxn, home: &str) {
    let req = txn.request();
    let event = req.header::<Event>().expect("an Event").expect("a readable Event");
    assert!(event.is("refer"), "the NOTIFY's Event: {:?}", event.token());
    assert_eq!(via_at(req.top_via()), home, "the NOTIFY at the referrer");
}

/// `t`'s caller calls its referrer through the home at `t.through`, the
/// referrer transfers her to `t.target`, and the call ends with the
/// caller's hang-up; each request the stack originates is checked against
/// the home of the leg it leaves on: `referrer_home` for the referrer's,
/// `caller_home` for the caller's and the target's.
async fn transfer(t: Transfer<'_>, (caller_home, referrer_home): (&str, &str)) {
    let through = super::home(t.through);
    let mut call = t.caller.invite(t.referrer).with_sdp(OFFER).through(through).send().await;
    let mut uas = t.referrer.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut caller_dialog = call.ack().await;
    t.referrer.receive("ACK").await;
    let mut referrer_dialog = uas.dialog();

    let refer_to = format!("<sip:target@{}>", t.target.addr());
    let mut refer = referrer_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &refer_to)
        .with_header("X-Api-Call", &allow(&t.target))
        .send()
        .await;
    refer.expect(202).await;
    let mut trying = t.referrer.receive("NOTIFY").await;
    assert_notify(&trying, referrer_home);
    trying.respond(200, "OK").await;

    let mut dialled = t.target.receive("INVITE").await;
    let invite = dialled.request().clone();
    assert_eq!(via_at(invite.top_via()), caller_home, "the target's INVITE");
    let held = String::from_utf8_lossy(invite.body()).into_owned();
    assert_eq!(connections(invite.body()), vec![ip_of(caller_home)], "the held c=: {held}");
    dialled.respond(200, "OK").with_sdp(TARGET_ANSWER).await;
    t.target.receive("ACK").await;
    let mut done = t.referrer.receive("NOTIFY").await;
    assert_notify(&done, referrer_home);
    done.respond(200, "OK").await;

    let mut target_realign = t.target.receive("INVITE").await;
    assert_eq!(via_at(target_realign.request().top_via()), caller_home, "the target's re-INVITE");
    target_realign.respond(200, "OK").with_sdp(TARGET_ACTIVE).await;
    t.target.receive("ACK").await;
    let mut caller_realign = t.caller.receive("INVITE").await;
    assert_eq!(via_at(caller_realign.request().top_via()), caller_home, "the caller's re-INVITE");
    caller_realign.respond(200, "OK").with_sdp(CALLER_REALIGNED).await;
    t.caller.receive("ACK").await;

    let mut released = t.referrer.receive("BYE").await;
    assert_eq!(via_at(released.request().top_via()), referrer_home, "the referrer's release");
    released.respond(200, "OK").await;
    let mut bye = caller_dialog.bye().await;
    t.target.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
}

/// carol calls alice from the south home, alice REFERs her to bob: the
/// target is dialled on carol's home, the south one.
#[tokio::test(start_paused = true)]
async fn a_transfer_of_a_south_caller_dials_its_target_on_the_south_home() {
    let run = TwoHomes::start("two-homes-transfer-south-caller", |p| {
        HomeRoutes::new(NORTH).route(SOUTH, p.alice, NORTH).transfers()
    })
    .await;
    let target = run.bob.clone().transfer_target();
    let parties =
        Transfer { caller: &run.carol, through: HOME_SOUTH, referrer: &run.alice, target };
    transfer(parties, (HOME_SOUTH, HOME_NORTH)).await;
    run.finish().await;
}

/// alice calls bob from the north home, bob REFERs her to dave: the
/// referrer's NOTIFYs leave from his home, the south one.
#[tokio::test(start_paused = true)]
async fn a_transfer_by_a_south_referrer_notifies_it_from_the_south_home() {
    let run = TwoHomes::start("two-homes-transfer-south-referrer", |p| {
        HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH).transfers()
    })
    .await;
    let target = run.dave.clone().transfer_target();
    let parties = Transfer { caller: &run.alice, through: HOME_NORTH, referrer: &run.bob, target };
    transfer(parties, (HOME_NORTH, HOME_SOUTH)).await;
    run.finish().await;
}
